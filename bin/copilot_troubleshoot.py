# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Guided troubleshooting: data not arriving, an alert that never fires, a slow search.

Each flow walks from cause to symptom and returns steps shaped like the check-up's
(``copilot_platform``), so the first step that is not OK is where to start. Rules
only, no LLM, nothing is written. Runs under the caller's session: what they cannot
read becomes ``unknown``, never "nothing there".

``rest(path) -> dict`` raises on HTTP errors; ``search(spl, earliest=None) -> rows``.
"""
from __future__ import annotations

import fnmatch
import re
import time
from urllib.parse import quote

import copilot_platform as cp
from copilot_platform import FAIL, OK, UNKNOWN, WARN, _entries, _iso, _num

FLOWS = ("data", "alert", "slow")
_INDEX_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,79}\Z")


class BadInput(ValueError):
    """The target is missing or cannot be searched for as given."""


def _q(v: str) -> str:
    """A value inside an SPL double-quoted literal; * would widen the match."""
    if "*" in v or "\n" in v:
        raise BadInput(v)
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _true(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "t", "yes")


def _mins(s: float) -> int:
    return int(s // 60)


class _Run:
    def __init__(self, rest, search, conf, lang):
        self.rest, self.search, self.en = rest, search, lang == "en"
        self.lang, self.th, self.steps = lang, cp.thresholds(conf), []
        self._seen: dict[str, bool] = {}
        self.similar: list[str] = []

    def t(self, zh: str, en: str) -> str:
        return en if self.en else zh

    def add(self, id_, title, verdict, summary, detail=None, advice=""):
        self.steps.append({"id": id_, "title": title, "verdict": verdict, "summary": summary,
                           "detail": detail or {}, "advice": advice})

    def failed(self, id_, title, e: Exception):
        reason = cp.friendly_error(e)
        self.add(id_, title, UNKNOWN, self.t(f"无法检查：{reason[0]}", f"Could not check: {reason[1]}"))

    def platform(self, check: dict):
        self.steps.append(cp._in_language(check, self.lang))

    def can_read(self, index: str) -> bool:
        """Splunk returns no rows, not an error, for an index the role may not read."""
        if index not in self._seen:
            rows = self.search(f"| tstats count where index={index} earliest=-24h")
            self._seen[index] = bool(rows) and _num(rows[0].get("count")) > 0
        return self._seen[index]

    def blind(self, id_, title, index: str) -> bool:
        if self.can_read(index):
            return False
        self.add(id_, title, UNKNOWN, self.t(
            f"无法检查：当前账号查不到 {index} 索引，请让管理员来跑这项排查。",
            f"Could not check: your account sees nothing in {index}. Ask an administrator to run this."))
        return True


# ------------------------------------------------------------- data -------

def _data(r: _Run, a: dict):
    index, st, host = a.get("index") or "", a.get("sourcetype") or "", a.get("host") or ""
    if not index and st:
        # The check-up names stale sourcetypes, not their index: take the busiest one.
        got = r.search(f"| tstats count where index=* sourcetype={_q(st)} earliest=0 latest=+3650d by index | sort -count | head 1")
        if not got:
            return r.add("arrival", r.t("最近一次写入", "Latest event"), FAIL, r.t(
                f"所有你能看到的索引里都没有 sourcetype 为 {st} 的数据。", f"No index you can see holds data with sourcetype {st}."), {},
                r.t("核对大小写和写法，或填上索引再查一次。", "Check its spelling and case, or name the index and try again."))
        index = str(got[0].get("index") or "")
    if not _INDEX_RE.match(index):
        raise BadInput(index)
    where = f"index={index}" + (f" sourcetype={_q(st)}" if st else "") + (f" host={_q(host)}" if host else "")

    # 1. May this user see the index at all? Everything below is empty if not.
    title, may_see = r.t("查看权限", "Permission"), False
    try:
        roles = _entries(r.rest("/services/authentication/current-context"))[0].get("roles") or []
        allowed, denied, default, filters = [], [], [], []
        for role in roles:
            c = _entries(r.rest(f"/services/authorization/roles/{quote(role, safe='')}"))[0]
            for pre in ("", "imported_"):
                allowed += c.get(pre + "srchIndexesAllowed") or []
                denied += c.get(pre + "srchIndexesDisallowed") or []
                default += c.get(pre + "srchIndexesDefault") or []
                filters.append(c.get(pre + "srchFilter") or "")
        hit = lambda pats: any(  # noqa: E731 — "*" does not cover the internal indexes
            fnmatch.fnmatchcase(index, p) and (not index.startswith("_") or p.startswith("_")) for p in pats)
        filters = [f.strip() for f in filters if f.strip()]
        if "*" in filters:  # role filters are ORed: one "*" lifts them all
            filters = []
        detail = {"roles": ", ".join(roles), "in_default_indexes": hit(default)}
        if hit(denied) or not hit(allowed):
            r.add("permission", title, FAIL, r.t(
                f"你的角色不能搜索索引 {index}：数据可能在，只是你看不到。",
                f"Your roles may not search index {index}: the data may be there, but you cannot see it."), detail,
                r.t("请管理员在 设置 → 角色 → 索引 里给你的角色加上这个索引。",
                    "Ask an administrator to add the index to your role under Settings > Roles > Indexes."))
            return
        if filters:
            detail["search_filter"] = " OR ".join(filters)
            r.add("permission", title, WARN, r.t(
                "你的角色带有搜索过滤条件，部分数据会被隐藏。", "Your role has a search filter that hides some data."), detail,
                r.t("对照下面的过滤条件，看要找的数据是否被排除。", "Check whether the filter below excludes the data you expect."))
        elif not hit(default):
            r.add("permission", title, OK, r.t(
                f"可以搜索 {index}，但它不在你的默认索引里：搜索时必须写上 index={index}。",
                f"You can search {index}, but it is not a default index for you: include index={index} in the search."), detail)
        else:
            r.add("permission", title, OK, r.t(f"可以搜索 {index}。", f"You can search {index}."), detail)
        may_see = True
    except Exception as e:  # noqa: BLE001
        r.failed("permission", title, e)

    # 2. Does the index exist and accept data?
    title, missing = r.t("索引", "Index"), False
    try:
        c = _entries(r.rest(f"/services/data/indexes/{index}"))[0]
        if _true(c.get("disabled")):
            r.add("index", title, FAIL, r.t(f"索引 {index} 已被停用，不接收数据。", f"Index {index} is disabled and takes no data."),
                  {"disabled": True}, r.t("在 设置 → 索引 里启用它。", "Enable it under Settings > Indexes."))
        else:
            r.add("index", title, OK, r.t(f"索引 {index} 存在且已启用。", f"Index {index} exists and is enabled."),
                  {"events": c.get("totalEventCount"), "size_mb": c.get("currentDBSizeMB"),
                   "retention_days": round(_num(c.get("frozenTimePeriodInSecs")) / 86400)})
    except Exception as e:  # noqa: BLE001
        low = str(e).lower()
        if "404" in low or "not found" in low or "could not find" in low:
            missing = True  # indexers may still have it: decided with the event count below
        else:
            r.failed("index", title, e)

    # 3. When did the last event get in, and with what time stamp?
    title = r.t("最近一次写入", "Latest event")
    row = None
    try:
        span = "earliest=0 latest=+3650d"
        got = r.search(f"| tstats count max(_indextime) as last_index max(_time) as last_time where {where} {span}")
        row = got[0] if got and _num(got[0].get("count")) else None
        if row is None and not may_see and not r.can_read(index):
            return r.add("arrival", title, UNKNOWN, r.t(
                f"查不到 {index} 的数据，但没能确认你的账号是否有权看它。",
                f"Nothing found in {index}, but it could not be confirmed that your account may see it."), {},
                r.t("请管理员来跑这项排查。", "Ask an administrator to run this."))
        if missing:
            r.add("index", r.t("索引", "Index"), OK if row else FAIL, r.t(
                f"本机没有定义 {index}，但索引器上有它的数据。" if row else f"找不到索引 {index}：可能写错了名字，或还没有创建。",
                f"{index} is not defined here, but the indexers hold data for it." if row
                else f"Index {index} was not found: the name may be wrong, or it was never created."), {},
                "" if row else r.t("核对名字；发往不存在的索引的数据会被丢弃，或进入 lastChanceIndex。",
                                   "Check the name. Data sent to a missing index is dropped, or goes to lastChanceIndex."))
        if row is None and missing:
            pass  # said above
        elif row is None:
            seen = r.search(f"| tstats count where index={index} {span} by sourcetype host | sort -count | head 10") \
                if st or host else []
            if seen:
                r.add("arrival", title, FAIL, r.t(
                    "这个索引里有数据，但没有符合你填的 sourcetype 或主机的。",
                    "The index has data, but none for the sourcetype or host you gave."),
                    {"found_instead": [{k: x.get(k) for k in ("sourcetype", "host", "count")} for x in seen]},
                    r.t("先看下面实际存在的名字，是不是大小写或写法不同。", "Compare with the names that do exist below: spelling or case may differ."))
            else:
                r.add("arrival", title, FAIL, r.t(f"索引 {index} 里没有任何数据。", f"Index {index} holds no data."), {},
                      r.t("数据从未到达：检查采集端的输入配置和目标索引名。",
                          "No data ever arrived: check the input and the target index name on the sending side."))
        else:
            now, li, lt = time.time(), _num(row.get("last_index")), _num(row.get("last_time"))
            age, off = max(0.0, now - li), lt - li
            detail = {"events": int(_num(row.get("count"))), "last_indexed": _iso(li), "last_event_time": _iso(lt)}
            if age >= 3600:
                h = age / 3600
                r.add("arrival", title, FAIL if h >= r.th["stale_fail_h"] else WARN, r.t(
                    f"最近一次写入是 {h:.1f} 小时前：数据到过，后来停了。",
                    f"The last event was indexed {h:.1f} hours ago: data used to arrive, then stopped."), detail,
                    r.t("对照停止的时间，看采集端当时有没有改配置、重启或证书过期。",
                        "Look at what changed on the sending side at that time: configuration, a restart, an expired certificate."))
            elif off > 300:
                r.add("arrival", title, FAIL, r.t(
                    f"数据正在写入，但时间戳比实际晚 {_mins(off)} 分钟：按「最近 N 分钟」搜不到。",
                    f"Data is arriving, but its time stamps are {_mins(off)} minutes in the future: a \"last N minutes\" search misses it."), detail,
                    r.t("接近整小时多半是 props.conf 没配 TZ，否则查数据源主机的时钟。",
                        "Near a whole hour, TZ is probably missing in props.conf. Otherwise check the source host's clock."))
            elif off < -3600:
                r.add("arrival", title, WARN, r.t(
                    f"数据正在写入，但最新的时间戳也比写入时间早 {_mins(-off)} 分钟：按「最近 N 分钟」搜不到。",
                    f"Data is arriving, but even its newest time stamp is {_mins(-off)} minutes before it was indexed: a \"last N minutes\" search misses it."), detail,
                    r.t("可能是时区或时间格式识别错了，也可能是采集端在补传旧数据。",
                        "The time zone or time format may be read wrongly, or the sender is catching up on old data."))
            else:
                r.add("arrival", title, OK, r.t(f"数据正在写入，最近一次在 {_mins(age)} 分钟前。",
                                                f"Data is arriving; the last event came {_mins(age)} minutes ago."), detail)
    except Exception as e:  # noqa: BLE001
        r.failed("arrival", title, e)

    # 4. The sender, 5. parsing: only when the user told us which.
    title = r.t("转发器", "Forwarder")
    if host:
        try:
            if not r.blind("forwarder", title, "_internal"):
                got = r.search(f"search index=_internal source=*metrics.log* group=tcpin_connections hostname={_q(host)} "
                               "earliest=-7d | stats count latest(_time) as last latest(fwdType) as type latest(version) as version")
                x = got[0] if got and _num(got[0].get("count")) else None
                if x is None:
                    r.add("forwarder", title, WARN, r.t(
                        f"近 7 天没有名为 {host} 的转发器连接。", f"No forwarder named {host} connected in the last 7 days."), {},
                        r.t("如果它走 syslog、HEC 或其他转发器中转，这是正常的；否则到这台主机上看 splunkd 是否在跑、outputs.conf 指向哪里。",
                            "That is normal if it sends through syslog, HEC or another forwarder. Otherwise check on that host that "
                            "splunkd is running and where outputs.conf points."))
                else:
                    gap = max(0.0, time.time() - _num(x.get("last")))
                    silent = gap > r.th["forwarder_silent_min"] * 60
                    r.add("forwarder", title, FAIL if silent else OK, r.t(
                        f"{host} 的转发器已 {_mins(gap)} 分钟没有连接。" if silent else f"{host} 的转发器在线。",
                        f"The forwarder on {host} has not connected for {_mins(gap)} minutes." if silent
                        else f"The forwarder on {host} is connected."),
                        {"last_seen": _iso(x.get("last")), "type": x.get("type"), "version": x.get("version")},
                        r.t("到这台主机上看 splunkd 服务和 splunkd.log 的 TcpOutputProc。",
                            "On that host, check the splunkd service and TcpOutputProc in splunkd.log.") if silent else
                        r.t("转发器在线但数据没来：查它的 inputs.conf 和读取日志文件的权限。",
                            "If its data is still missing, check its inputs.conf and file read permissions."))
        except BadInput:
            raise
        except Exception as e:  # noqa: BLE001
            r.failed("forwarder", title, e)
    if st:
        title = r.t("解析", "Parsing")
        try:
            if not r.blind("parsing", title, "_internal"):
                got = r.search("search index=_internal sourcetype=splunkd (component=DateParserVerbose OR "
                               "component=AggregatorMiningProcessor OR component=LineBreakingProcessor) "
                               f"(log_level=WARN OR log_level=ERROR) {_q(st)} earliest=-24h "
                               "| stats count latest(_raw) as sample by component | sort -count")
                if got:
                    n = sum(int(_num(x.get("count"))) for x in got)
                    r.add("parsing", title, WARN, r.t(f"近 24 小时有 {n} 条关于 {st} 的解析警告。",
                                                      f"{n} parsing warnings about {st} in the last 24 hours."),
                          {"warnings": [{"component": x.get("component"), "count": x.get("count"),
                                         "sample": str(x.get("sample") or "")[:300]} for x in got]},
                          r.t("DateParserVerbose 是时间戳没认出来，LineBreakingProcessor 是单行超长被截断，"
                              "AggregatorMiningProcessor 是多行合并出错；都在 props.conf 里按 sourcetype 配。",
                              "DateParserVerbose: the time stamp was not recognised. LineBreakingProcessor: a line was too long and got cut. "
                              "AggregatorMiningProcessor: lines were merged wrongly. All are set per sourcetype in props.conf."))
                else:
                    r.add("parsing", title, OK, r.t(f"近 24 小时没有关于 {st} 的解析警告。",
                                                    f"No parsing warnings about {st} in the last 24 hours."))
        except BadInput:
            raise
        except Exception as e:  # noqa: BLE001
            r.failed("parsing", title, e)

    # 6. The receiving side.
    r.platform(cp.check_index_queues(r.search, r.th))
    r.platform(cp.check_license_usage(r.rest, r.th))
    r.platform(cp.check_disk_space(r.search, r.th))


# ------------------------------------------------------- saved search -----

def _saved(r: _Run, name: str) -> dict | None:
    """The named search; a partial name works when it fits exactly one."""
    c = _saved_exact(r, name)
    if c is None:
        data = r.rest(f"/servicesNS/-/-/saved/searches?search={quote(name, safe='')}")
        names = sorted({str(e.get("name")) for e in (data or {}).get("entry") or [] if name.lower() in str(e.get("name")).lower()})
        if len(names) == 1:
            return _saved_exact(r, names[0])
        r.similar = names[:10]
    return c


def _saved_exact(r: _Run, name: str) -> dict | None:
    try:
        data = r.rest(f"/servicesNS/-/-/saved/searches/{quote(name, safe='')}")
    except Exception as e:  # noqa: BLE001
        low = str(e).lower()
        if "404" in low or "not found" in low or "could not find" in low:
            return None
        raise
    found = [{**(e.get("content") or {}), "_name": e.get("name") or name, "_app": (e.get("acl") or {}).get("app") or ""}
             for e in (data or {}).get("entry") or []]
    if not found:
        return None
    # One name can exist in several apps: the one that runs is the one people mean.
    found.sort(key=lambda c: (_true(c.get("disabled")), not _true(c.get("is_scheduled"))))
    return {**found[0], "_also_in": ", ".join(sorted({c["_app"] for c in found[1:]}))}


def _name(a: dict) -> str:
    name = a.get("savedsearch") or ""
    if not name:
        raise BadInput(name)
    return name


def _no_such_search(r: _Run, name: str):
    r.add("definition", r.t("定义", "Definition"), FAIL, r.t(
        f"找不到名为「{name}」的已保存搜索，或你无权查看。", f"No saved search named \"{name}\", or you may not see it."),
        {"similar": [{"name": n} for n in r.similar]} if r.similar else {},
        r.t("下面是名字相近的，用完整的名字再查一次。", "Names that are close are listed below: try again with the full one.") if r.similar
        else r.t("核对名字；它可能是别人的私有对象。", "Check the name. It may be private to another user."))


def _alert(r: _Run, a: dict):
    name = _name(a)
    title = r.t("定义", "Definition")
    try:
        c = _saved(r, name)
    except Exception as e:  # noqa: BLE001
        return r.failed("definition", title, e)
    if c is None:
        return _no_such_search(r, name)

    name = c["_name"]
    cron = c.get("cron_schedule") or ""
    detail = {"name": name, "app": c["_app"], "same_name_in": c["_also_in"], "cron": cron, "earliest": c.get("dispatch.earliest_time"),
              "latest": c.get("dispatch.latest_time"), "next_run": c.get("next_scheduled_time")}
    if _true(c.get("disabled")):
        return r.add("definition", title, FAIL, r.t("这条告警已停用。", "This alert is disabled."), detail,
                     r.t("确认是不是有意停用，不是就启用它。", "Enable it, unless it was turned off on purpose."))
    if not _true(c.get("is_scheduled")):
        return r.add("definition", title, FAIL, r.t("它没有设置定时运行，所以永远不会触发。", "It has no schedule, so it never fires."),
                     detail, r.t("编辑告警，设置运行时间。", "Edit the alert and set a schedule."))
    r.add("definition", title, OK, r.t(f"已启用，按 {cron} 运行。", f"Enabled, runs on {cron}."), detail)
    actions = [x.strip() for x in str(c.get("actions") or "").split(",") if x.strip()]
    # No condition and nothing to do with the results: a scheduled report, not an alert.
    report = str(c.get("alert_type") or "always") == "always" and not actions \
        and not _true(c.get("alert.track")) and not _true(c.get("alert.suppress"))

    # Did the scheduler run it, and what came back?
    runs = None
    title = r.t("运行记录", "Runs")
    try:
        if not r.blind("runs", title, "_internal"):
            rows = r.search(f"search index=_internal sourcetype=scheduler savedsearch_name={_q(name)} app={_q(c['_app'])} earliest=-7d "
                            "| stats count latest(_time) as last max(result_count) as most sum(eval(if(result_count>0,1,0))) as hits "
                            "sum(eval(if(suppressed>0,1,0))) as suppressed latest(reason) as reason by status")
            by = {str(x.get("status")): x for x in rows}
            total = sum(int(_num(x.get("count"))) for x in rows)
            good = by.get("success") or {}
            n_ok = int(_num(good.get("count")))
            skipped = int(_num((by.get("skipped") or {}).get("count")))
            detail = {"by_status": [{"status": s, "count": x.get("count"), "last": _iso(x.get("last")),
                                     "reason": str(x.get("reason") or "")[:200]} for s, x in by.items()]}
            if not total:
                r.add("runs", title, FAIL, r.t("近 7 天调度器没有运行过它。", "The scheduler has not run it in the last 7 days."), detail,
                      r.t("看 cron 表达式是否正确；刚建的告警要等到下一次运行时间。搜索头集群里请确认日志已转发到索引器。",
                          "Check the cron expression. A new alert waits for its next run time. On a search head cluster, make sure logs are forwarded to the indexers."))
            else:
                runs = good
                bad = total - n_ok
                verdict = FAIL if n_ok == 0 or skipped / total * 100 >= r.th["skipped_fail_pct"] else WARN if bad else OK
                r.add("runs", title, verdict, r.t(
                    f"近 7 天调度 {total} 次，成功 {n_ok} 次" + (f"，跳过 {skipped} 次。" if skipped else "。"),
                    f"Scheduled runs in 7 days: {total}, succeeded: {n_ok}" + (f", skipped: {skipped}." if skipped else ".")), detail,
                    "" if verdict == OK else r.t("被跳过时多半是搜索并发打满，或上一次还没跑完：错开运行时间，或缩短搜索范围。其他状态看下面的 reason。",
                                                 "Skips usually mean search concurrency is full or the previous run had not finished: move the schedule "
                                                 "or shorten the time range. For other states, see the reason below."))
    except BadInput:
        raise
    except Exception as e:  # noqa: BLE001
        r.failed("runs", title, e)

    if runs is not None and _num(runs.get("count")):
        most, hits, n_ok = int(_num(runs.get("most"))), int(_num(runs.get("hits"))), int(_num(runs.get("count")))
        title = r.t("触发条件", "Trigger")
        kind, cmp_ = str(c.get("alert_type") or ""), str(c.get("alert_comparator") or "")
        need = _num(c.get("alert_threshold"))
        detail = {"runs_with_results": hits, "most_results": most, "condition": " ".join(
            str(x) for x in (kind, cmp_, c.get("alert_threshold"), c.get("alert_condition")) if x)}
        above = kind.startswith("number of") and cmp_ in ("greater than", "")
        if report or kind in ("always", ""):
            r.add("trigger", title, WARN if report else OK, r.t(
                "它是定时报表，没有触发条件：只会运行，不会告警。" if report else "没有附加条件：每次运行都会触发。",
                "It is a scheduled report with no trigger condition: it runs but never alerts." if report
                else "No condition: it fires on every run."), detail,
                r.t("如果想让它告警，把它另存为告警并设置触发条件。", "To be alerted, save it as an alert and set a trigger condition.") if report else "")
        elif not above and not (kind == "number of events" and cmp_ == "less than" and hits < n_ok and need > 0):
            r.add("trigger", title, UNKNOWN, r.t(
                f"{n_ok} 次成功运行中有 {hits} 次搜到结果。这种触发条件只看运行记录判断不了是否满足过。",
                f"{hits} of {n_ok} successful runs found results. The run history alone cannot tell whether this kind of condition was ever met."),
                detail, r.t("手动运行一次搜索，对照下面的条件看是否满足。", "Run the search by hand and compare the result with the condition below."))
        elif not hits and above:
            wide = _count_last_day(r, c)
            if wide:
                detail["results_last_24h"] = wide
            r.add("trigger", title, FAIL, r.t(
                f"{n_ok} 次成功运行都没有搜到结果，所以没有触发。" + (f"把范围放宽到 24 小时有 {wide} 条。" if wide else ""),
                f"None of its {n_ok} successful runs found anything, so it did not fire." + (f" Over the last 24 hours the same search finds {wide}." if wide else "")),
                detail,
                r.t("搜索本身有结果，只是每次运行的时间范围没覆盖到：数据可能晚到，把起始时间提前，或让范围比运行间隔更长。",
                    "The search does match, but each run's time range misses it: data may arrive late. Start the range earlier, or make it longer than the interval between runs.")
                if wide else r.t("先确认要找的数据在不在：用「数据没进来」排查，再核对搜索里的字段名和取值。",
                                 "First confirm the data is there with the missing data flow, then check field names and values in the search."))
        elif above and most <= need:  # hosts and sources can only be fewer than the results
            r.add("trigger", title, FAIL, r.t(
                f"搜到过结果，但最多一次只有 {most} 条，没有超过触发条件 {need:.0f}。",
                f"It did find results, but at most {most} in one run, which does not exceed the threshold of {need:.0f}."), detail,
                r.t("按实际数量调低阈值，或加长每次搜索的时间范围。", "Lower the threshold to match real volumes, or widen the time range."))
        else:  # for hosts and sources the count itself is not in the run history
            r.add("trigger", title, OK if kind == "number of events" else UNKNOWN, r.t(f"{n_ok} 次成功运行中有 {hits} 次搜到结果，最多 {most} 条。",
                                            f"{hits} of {n_ok} successful runs found results, at most {most}."), detail)

        title = r.t("抑制", "Throttling")
        sup = int(_num(runs.get("suppressed")))
        if _true(c.get("alert.suppress")):
            detail = {"period": c.get("alert.suppress.period"), "fields": c.get("alert.suppress.fields"), "suppressed_runs": sup}
            r.add("throttle", title, WARN if sup else OK, r.t(
                f"开启了抑制（{detail['period']}），近 7 天有 {sup} 次运行的告警被压住。" if sup else "开启了抑制，近 7 天没有压住过告警。",
                f"Throttling is on ({detail['period']}) and held back alerts in {sup} runs in 7 days." if sup
                else "Throttling is on but held nothing back in 7 days."), detail,
                r.t("如果这正是你在找的告警，缩短抑制时间，或按字段（例如 src、user）抑制。",
                    "If that is the alert you are looking for, shorten the period or throttle by field, such as src or user.") if sup else "")

    title = r.t("告警动作", "Actions")
    track = _true(c.get("alert.track"))
    if report:
        pass  # said above
    elif not actions:
        r.add("actions", title, OK if track else FAIL, r.t(
            "只记录在「已触发告警」里，不会发邮件或通知。" if track else "没有配置任何动作：触发了也没有人会知道。",
            "It is only listed under Triggered Alerts; no email or notification is sent." if track
            else "No action is set: nobody would know if it fired."), {"track": track},
            "" if track else r.t("编辑告警，加上邮件、Webhook 或「添加到已触发告警」。",
                                 "Edit the alert and add email, a webhook or Add to Triggered Alerts."))
    else:
        try:
            if not r.blind("actions", title, "_internal"):
                src = " OR ".join('(sourcetype=splunk_python "sendemail")' if x == "email"
                                  else f"(component=sendmodalert {_q('action=' + x)})" for x in actions)
                errs = r.search(f"search index=_internal ERROR earliest=-7d ({src}) | stats count latest(_raw) as sample")
                n = int(_num(errs[0].get("count"))) if errs else 0
                r.add("actions", title, WARN if n else OK, r.t(
                    f"动作 {', '.join(actions)} 近 7 天有 {n} 条报错（可能来自其他告警）。" if n else f"动作 {', '.join(actions)} 近 7 天没有报错。",
                    f"The actions {', '.join(actions)} logged {n} errors in 7 days, possibly for other alerts." if n
                    else f"The actions {', '.join(actions)} logged no errors in 7 days."),
                    {"actions": ", ".join(actions), **({"sample": str(errs[0].get("sample") or "")[:300]} if n else {})},
                    r.t("看下面的报错样例：常见是邮件服务器、收件人或 Webhook 地址的问题。",
                        "Read the sample error below. Usual causes are the mail server, the recipient or the webhook URL.") if n else "")
        except BadInput:
            raise
        except Exception as e:  # noqa: BLE001
            r.failed("actions", title, e)


def _count_last_day(r: _Run, c: dict) -> int:
    """How much the alert's own search finds over 24 h; 0 when that cannot be told."""
    from copilot_toolguard import is_read_only
    spl = str(c.get("search") or "").strip()
    try:
        if not spl or not is_read_only(spl)[0]:  # macros are refused: one could hide a command that writes
            return 0
        spl = spl if spl.startswith("|") else "search " + spl
        got = r.search(f"{spl} | stats count", "-24h")
        return int(_num(got[0].get("count"))) if got else 0
    except Exception:  # noqa: BLE001 — an extra hint only
        return 0


# ------------------------------------------------------------- slow -------

def _spl_findings(r: _Run, spl: str, all_time: bool) -> list[dict]:
    # Literals are blanked first: a pipe or "join" inside quotes is not a command.
    bare = re.sub(r'"(?:\\.|[^"\\])*"', '""', spl)
    head, *rest = bare.split("|")
    out = []

    def add(what, zh, en):
        out.append({"pattern": what, "note": r.t(zh, en)})
    if all_time and head.strip():  # "| inputlookup …" has no time range to set
        add("all time", "没有限定时间范围，会扫描全部历史。", "No time range: it scans all history.")
    if head.strip() and not head.strip().startswith("`"):
        idx = re.findall(r"(?i)\bindex\s*(?:=|::)\s*(\S+)|\bindex\s+in\s*\(([^)]*)\)", head)
        if not idx:
            add("no index", "没有写 index，会搜索你的全部默认索引。", "No index is named: it searches all your default indexes.")
        elif any(a == "*" for a, _b in idx) or re.search(r'index\s*=\s*"\*"', spl):
            add("index=*", "搜索了全部索引，改成具体的索引名。", "It searches every index: name the ones you need.")
        if re.search(r"(?:^|[\s=(])\*[^\s*)=]", head):
            add("*xxx", "以通配符开头的词用不上索引，只能逐条读取。", "A term that starts with a wildcard cannot use the index, so every event is read.")
    cmds = [m.group(1).lower() for s in rest if (m := re.match(r"\s*([A-Za-z]+)", s))]
    for cmd, zh, en in (
            ("transaction", "transaction 很耗内存，多数情况可以换成 stats。", "transaction uses a lot of memory; stats usually does the job."),
            ("join", "join 要跑子搜索并受行数限制，多数情况可以换成 stats。", "join runs a subsearch with row limits; stats usually does the job."),
            ("map", "map 会为每一行再跑一次搜索。", "map runs one more search per row."),
            ("append", "append 会多跑一次完整搜索，可以合并成一个 OR 条件。", "append runs a second full search; an OR condition may replace it.")):
        if cmd in cmds:
            add(cmd, zh, en)
    if "search" in cmds and cmds[0] in ("search", "where"):
        add("late filter", "过滤写在第一个竖线之后，能挪到最前面就挪过去。", "It filters after the first pipe; move the filter to the front where possible.")
    return out


def _slow(r: _Run, a: dict):
    name, spl, all_time = a.get("savedsearch") or "", a.get("spl") or "", False
    if not name and not spl:
        raise BadInput("")
    if name and name == spl:  # typed into one box: a saved search by that name wins, else SPL if it looks like it
        try:
            exact = _saved_exact(r, name)
        except Exception as e:  # noqa: BLE001
            return r.failed("definition", r.t("定义", "Definition"), e)
        if exact is None and re.search(r"\||^\s*search\s|\w\s*=\s*\S", spl):
            name = ""
    if name:
        try:
            c = _saved(r, name)
        except Exception as e:  # noqa: BLE001
            return r.failed("definition", r.t("定义", "Definition"), e)
        if c is None:
            return _no_such_search(r, name)
        name, spl = c["_name"], str(c.get("search") or "")
        all_time = str(c.get("dispatch.earliest_time") or "0") == "0" and "earliest" not in spl

    fast = False
    if name:
        title = r.t("实际耗时", "Measured run time")
        try:
            if not r.blind("history", title, "_audit"):
                x = (r.search(f"search index=_audit action=search info=completed savedsearch_name={_q(name)} earliest=-7d "
                              "| where total_run_time < 2592000 | stats count as runs avg(total_run_time) as avg_s max(total_run_time) as max_s "
                              "sum(scan_count) as scan sum(event_count) as events") or [{}])[0]
                n, scan, ev = int(_num(x.get("runs"))), _num(x.get("scan")), _num(x.get("events"))
                if not n:
                    r.add("history", title, UNKNOWN, r.t("近 7 天没有它的运行记录。", "No runs recorded in the last 7 days."))
                else:
                    avg, eff = _num(x.get("avg_s")), min(ev / scan, 1.0) if scan else None
                    fast = avg < 5 and _num(x.get("max_s")) < 30
                    wasteful = eff is not None and scan >= 100000 and eff < 0.1
                    r.add("history", title, WARN if avg >= 30 or wasteful else OK, r.t(
                        f"近 7 天运行 {n} 次，平均 {avg:.1f} 秒。" + (f"每读 100 条只用上 {eff * 100:.1f} 条。" if wasteful else ""),
                        f"{n} runs in 7 days, {avg:.1f} s on average." + (f" Of every 100 events read, {eff * 100:.1f} were used." if wasteful else "")),
                        {"runs": n, "avg_s": round(avg, 1), "max_s": round(_num(x.get("max_s")), 1), "scanned": int(scan), "matched": int(ev)},
                        r.t("读得多、用得少：把过滤条件写进第一个竖线之前，并写明索引和 sourcetype。",
                            "It reads far more than it uses: put filters before the first pipe and name the index and sourcetype.") if wasteful else "")
        except BadInput:
            raise
        except Exception as e:  # noqa: BLE001
            r.failed("history", title, e)

    title = r.t("搜索写法", "How it is written")
    found = _spl_findings(r, spl, all_time)
    r.add("spl", title, WARN if found and not fast else OK, r.t(
        "没有发现常见的低效写法。" if not found else f"有 {len(found)} 处写法可以改进，但它本来就跑得很快。" if fast
        else f"有 {len(found)} 处写法会拖慢搜索。",
        "No common slow patterns found." if not found else f"Patterns that could be improved: {len(found)}, but it already runs fast." if fast
        else f"Patterns that slow it down: {len(found)}."),
        {"spl": spl[:500], **({"same_name_in": c["_also_in"]} if name and c["_also_in"] else {}), **({"findings": found} if found else {})},
        r.t("到「搜索性能」页点「优化」，可以拿到改写并核对结果数。",
            "On the Search performance tab, Optimize gives a rewrite and compares result counts.") if found else "")

    if re.search(r"(?i)\b(tstats|datamodel|from\s+datamodel|pivot)\b", spl):
        r.platform(cp.check_datamodel_accel(r.rest, r.th))
    r.platform(cp.check_search_concurrency(r.rest, r.search, r.th))
    r.platform(cp.check_disk_space(r.search, r.th))


# -------------------------------------------------------------- run -------

def run(flow: str, args: dict, rest, search, conf: dict | None = None, lang: str = "zh") -> dict:
    """{flow, verdict, culprit, conclusion, checks}. Raises BadInput for a bad target."""
    if flow not in FLOWS:
        raise BadInput(flow)
    r = _Run(rest, search, conf, lang)
    {"data": _data, "alert": _alert, "slow": _slow}[flow](r, {k: str(v or "").strip() for k, v in args.items()})
    first = next((s for v in (FAIL, WARN) for s in r.steps if s["verdict"] == v), None)
    unknown = sum(s["verdict"] == UNKNOWN for s in r.steps)
    if first:
        text = r.t(f"先处理「{first['title']}」：{first['summary']}", f"Start with \"{first['title']}\": {first['summary']}")
    elif unknown:
        text = r.t(f"查得了的步骤都正常，还有 {unknown} 项查不了。", f"Every step that could be checked is fine; {unknown} could not be checked.")
    else:
        text = r.t("各步骤都正常，没有发现问题。", "Every step is fine; no problem found.")
    return {"flow": flow, "verdict": first["verdict"] if first else UNKNOWN if unknown else OK,
            "culprit": first["id"] if first else "", "conclusion": text, "checks": r.steps}


def run_live(sk: str, flow: str, args: dict, conf: dict | None = None, lang: str = "zh") -> dict:
    """``run`` against this Splunk, as the user who owns the session key."""
    import json

    import splunk.rest as rest
    from copilot_schema import oneshot

    def rest_json(path):
        _r, content = rest.simpleRequest(f"{path}{'&' if '?' in path else '?'}output_mode=json&count=0", sessionKey=sk,
                                         method="GET", raiseAllErrors=True)
        return json.loads(content)

    return run(flow, args, rest_json,
               lambda spl, earliest=None: oneshot(sk, spl, count=50, earliest=earliest, max_time=30), conf, lang)
