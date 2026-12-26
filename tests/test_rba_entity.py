# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""ES risk notables are about their risk object, not the search head (2.0.17 ES
final run: the `Risk - 24 Hour Risk Threshold Exceeded - Rule` notable for
srv-app01 clustered as host=rst-splunk-esv — the `host` of a notable is the
search head that wrote it). The alert feed / noise SPL picks the same subject."""
from __future__ import annotations

import json

import copilot_alerts
import copilot_masking as M
import copilot_noise
import copilot_prompts
import copilot_triage as t

SEARCH_HEAD = "rst-splunk-esv"


def _rba_notable(obj="srv-app01", kind="system", **extra):
    """A `| fields *` row of an ES 8.7 risk threshold notable (index=notable)."""
    row = {
        "_time": "2026-10-15T11:00:24.000+00:00", "all_risk_objects": obj,
        "annotations.mitre_attack": "T1110", "app_name": "SA-ThreatIntelligence",
        "contributing_events_search": f'| savedsearch "Risk - 24 Hour Risk Threshold Exceeded - Rule" '
                                      f'| search risk_object="{obj}"',
        "disposition": "disposition:6", "entity": obj, "entity_type": kind,
        "event_id": "011d1b1e-60f3-403c-9946-de0095760e41@@notable@@time1792062024",
        "eventtype": ["modnotable_results", "notable", "risk_notables"], "host": SEARCH_HEAD,
        "index": "notable", "normalized_risk_object": obj.lower(), "orig_time": "1792062024",
        "risk_object": obj, "risk_object_type": kind, "risk_score": "120", "risk_threshold": "100",
        "search_name": "Risk - 24 Hour Risk Threshold Exceeded - Rule", "severity": "medium",
        "source": "Risk - 24 Hour Risk Threshold Exceeded - Rule", "sourcetype": "stash",
    }
    row.update(extra)
    return dict(sorted(row.items()))


def _wp_notable():
    return {"search_name": "WP - Brute Force Followed By Successful Login", "severity": "high",
            "src": "10.10.20.57", "dest": "srv-app01", "user": "deploy", "host": SEARCH_HEAD,
            "index": "notable", "sourcetype": "stash"}


# ------------------------------------------------------------ triage clusters
def test_rba_system_notable_entity_is_the_risk_object():
    c = t.cluster_alerts([_rba_notable()])[0]
    assert (c["entity_field"], c["entity"]) == ("dest", "srv-app01")
    assert c["signature"] == "Risk - 24 Hour Risk Threshold Exceeded - Rule"


def test_rba_user_notable_entity_is_a_user():
    c = t.cluster_alerts([_rba_notable("j.chen", "user")])[0]
    assert (c["entity_field"], c["entity"]) == ("user", "j.chen")


def test_rba_other_type_keeps_its_field():
    c = t.cluster_alerts([_rba_notable("app-key-7", "other")])[0]
    assert (c["entity_field"], c["entity"]) == ("risk_object", "app-key-7")


def test_es8_finding_entity_pair_alone():
    row = {"search_name": "ATT&CK Tactic Threshold Exceeded For Object Over Previous 7 Days",
           "entity": "WS-FIN-07", "entity_type": "system", "host": SEARCH_HEAD}
    c = t.cluster_alerts([row])[0]
    assert (c["entity_field"], c["entity"]) == ("dest", "WS-FIN-07")


def test_untyped_entity_field_is_not_taken_as_a_risk_object():
    c = t.cluster_alerts([{"search_name": "R", "entity": "x", "src": "10.0.0.5", "host": SEARCH_HEAD}])[0]
    assert (c["entity_field"], c["entity"]) == ("src", "10.0.0.5")


def test_wp_notable_unchanged():
    c = t.cluster_alerts([_wp_notable()])[0]
    assert (c["entity_field"], c["entity"]) == ("src", "10.10.20.57")


def test_rba_sample_keeps_the_risk_object_under_the_cap():
    row = _rba_notable(**{f"annotations.zz_{i:02d}": "v" for i in range(30)})
    sample = t._trim_sample(row)
    assert sample["risk_object"] == "srv-app01" and sample["risk_object_type"] == "system"
    assert sample["risk_score"] == "120"


# ------------------------------------------------------------------- masking
def test_user_risk_object_is_masked_in_keys_and_samples():
    c = t.cluster_alerts([_rba_notable("mwong_ops", "user")])[0]
    entry = t.build_llm_input([c], M.MODE_CLOUD)[0]
    assert "mwong_ops" not in entry["entity"]
    s = entry["samples"][0]
    for k in ("risk_object", "normalized_risk_object", "all_risk_objects", "entity"):
        assert "mwong_ops" not in str(s.get(k, "")), k


def test_system_risk_object_is_not_masked_as_a_user():
    doc = M.mask_doc(_rba_notable(), M.MODE_CLOUD)
    assert doc["risk_object"] == "srv-app01" and doc["entity"] == "srv-app01"


# ----------------------------------------------------- alert feed / noise SPL
def test_noise_spl_uses_the_same_subject_and_dash_fallback():
    spl = copilot_noise.notable_spl("notable", 30)
    assert copilot_alerts.subject_evals('"-"') in spl
    assert 'true(), "-")| eval subject_value=' in spl


_DRILL = '| from datamodel:"Risk.All_Risk" | search normalized_risk_object="mwong_ops" risk_object_type="user"'


def test_user_risk_object_is_masked_inside_notable_spl_without_a_vault():
    row = _rba_notable("mwong_ops", "user", drilldown_search=_DRILL)
    doc = M.mask_doc(row, M.MODE_CLOUD)
    for k in ("contributing_events_search", "drilldown_search"):
        assert "mwong_ops" not in doc[k].lower(), doc[k]
    assert f'risk_object="{doc["risk_object"]}"' in doc["contributing_events_search"]
    assert 'risk_object_type="user"' in doc["drilldown_search"]  # only the value is masked


def test_system_risk_object_spl_is_left_alone():
    row = _rba_notable(drilldown_search=_DRILL.replace("mwong_ops", "srv-app01").replace('"user"', '"system"'))
    doc = M.mask_doc(row, M.MODE_CLOUD)
    assert doc["contributing_events_search"] == row["contributing_events_search"]
    assert doc["drilldown_search"] == row["drilldown_search"]


def test_notable_spl_placeholder_restores_when_the_model_echoes_it():
    for mode in (M.MODE_CLOUD, M.MODE_PRIVATE):
        v = M.begin_vault(mode)
        try:
            c = t.cluster_alerts([_rba_notable("mwong_ops", "user", drilldown_search=_DRILL)])[0]
            entry = t.build_llm_input([c], mode)[0]
            s = entry["samples"][0]
            tok = entry["entity"]
            assert "#" in tok and "mwong_ops" not in str(entry)
            assert s["risk_object"] == tok and f'risk_object="{tok}"' in s["contributing_events_search"]
            # the model hands the notable's SPL back as a next step
            echoed = s["contributing_events_search"]
            assert v.unmask_spl(echoed) == _rba_notable("mwong_ops", "user")["contributing_events_search"]
            assert "mwong_ops" in v.unmask_text(f"Review {tok}'s risk events: {s['drilldown_search']}")
        finally:
            M.end_vault()


# ------------------------------------------------- host: notables vs raw rows
def test_notable_host_is_only_the_last_resort():
    # ES "Access - Excessive Failed Logins" notable: dest + host (search head) -> dest
    row = {"search_name": "Access - Excessive Failed Logins - Rule", "dest": "DC01", "host": SEARCH_HEAD,
           "index": "notable"}
    assert t.cluster_alerts([row])[0]["entity_field"] == "dest"
    # a risk object without a type still marks a notable
    row = {"search_name": "R", "risk_object": "x", "dest_ip": "10.1.2.3", "host": SEARCH_HEAD}
    assert t.cluster_alerts([row])[0]["entity_field"] == "dest_ip"
    # Manual finding with nothing but the search head: host still beats no entity
    c = t.cluster_alerts([{"search_name": "Manual Finding Event - Rule", "host": SEARCH_HEAD,
                           "index": "notable"}])[0]
    assert (c["entity_field"], c["entity"]) == ("host", SEARCH_HEAD)


def test_raw_row_keeps_the_endpoint_host():
    """A pasted / chat / raw event: host is the endpoint that logged it, ahead of
    the peer in dest / dest_ip / dvc (the order before 2.0.18)."""
    row = {"signature": "Outbound beacon", "host": "WS-FIN-07", "dest_ip": "185.220.101.4", "dest": "cdn",
           "index": "proxy"}
    assert t.cluster_alerts([row])[0]["entity"] == "WS-FIN-07"


def test_subject_spl_order():
    spl = copilot_alerts.list_spl("notable", limit=10, severity=None, rule=None, since=None, until=None, before=None)
    f = spl[spl.index("eval subject_field="):spl.index("| eval subject_value=")]
    v = spl[spl.index("| eval subject_value="):]
    # risk object first, typed: any `user` -> user, all `system` -> dest; blank values / types don't count
    assert f.index("risk_object_type") < f.index('"dest"')
    assert 'isnotnull(mvfind(risk_object_type, "(?i)^[[:space:]]*user[[:space:]]*$")), "user"' in f
    assert 'isnull(mvfind(risk_object_type, "(?i)^(?![[:space:]]*(?:system)?[[:space:]]*$)")), "dest"' in f
    assert ('isnotnull(mvfind(risk_object, "[[:graph:]]")) AND '
            'isnotnull(mvfind(risk_object_type, "[[:graph:]]"))') in f
    assert "\\" not in f  # no SPL string escapes to get wrong
    # host keeps its place off notables, and is the last resort on them
    assert f.index('isnotnull(user), "user"') < f.index('lower(index)!="notable"') < f.index('"src_ip"')
    assert f.rstrip().endswith('isnotnull(host), "host", true(), null())')
    assert v.index("mvindex(risk_object, mvfind(") < v.index("mvindex(dest,0)") < v.index("mvindex(src_ip,0)")


def test_python_risk_entity_matches_the_spl_rules():
    assert t.risk_entity({"risk_object": "x", "risk_object_type": " User "}) == ("user", "x")
    assert t.risk_entity({"risk_object": ["", "x"], "risk_object_type": ["system", "user"]}) == ("user", "x")
    assert t.risk_entity({"risk_object": "", "risk_object_type": "system", "entity": "e",
                          "entity_type": "system"}) == ("dest", "e")
    assert t.risk_entity({"risk_object": "x", "risk_object_type": "  "}) is None


# ----------------------------------------------- masking: review findings
C = M.MODE_CLOUD


def test_result_rows_mask_user_risk_objects_by_row_type():
    rows = M.mask_spl_rows("index=risk | stats sum(risk_score) as s by risk_object risk_object_type",
                           [{"risk_object": "mwong_ops", "risk_object_type": "user", "s": "120"},
                            {"risk_object": "srv-app01", "risk_object_type": "system", "s": "40"}], C)
    assert "mwong_ops" not in str(rows[0]) and rows[0]["s"] == "120"
    assert rows[1]["risk_object"] == "srv-app01"
    # a renamed risk object column has no type next to it: strict
    rows = M.mask_spl_rows("index=risk | stats values(risk_object) as objs by risk_score",
                           [{"objs": ["mwong_ops"], "risk_score": "1"}], C)
    assert "mwong_ops" not in str(rows)
    rows = M.mask_spl_rows("index=notable | table risk_object", [{"risk_object": "mwong_ops"}], C)
    assert "mwong_ops" not in str(rows)


def test_spl_and_text_mask_risk_objects_fail_closed():
    assert "mwong_ops" not in M.mask_spl('index=risk risk_object="mwong_ops" risk_object_type=user', C)
    assert "mwong_ops" not in M.mask_spl("| tstats count from datamodel=Risk where "
                                         "All_Risk.normalized_risk_object=mwong_ops by All_Risk.risk_object", C)
    out = M.mask_text("risk_object=mwong_ops risk_object_type=user", C)
    assert "mwong_ops" not in out and "risk_object_type=user" in out
    # a wildcard is no value
    assert M.mask_spl('index=risk risk_object="*"', C) == 'index=risk risk_object="*"'


def test_multivalue_type_with_any_user_masks_every_value():
    doc = M.mask_doc({"risk_object": ["srv1", "mwong_ops"], "risk_object_type": ["system", "user"],
                      "all_risk_objects": ["srv1", "mwong_ops"]}, C)
    assert "mwong_ops" not in str(doc) and "srv1" not in str(doc)


def test_all_risk_objects_relaxes_only_known_system_objects():
    doc = M.mask_doc({"risk_object": "srv1", "risk_object_type": "system",
                      "all_risk_objects": ["srv1", "mwong_ops"]}, C)
    assert doc["risk_object"] == "srv1" and doc["all_risk_objects"][0] == "srv1"
    assert "mwong_ops" not in str(doc)
    # the live ES 8.7 notable (all system) passes through
    doc = M.mask_doc(_rba_notable(), C)
    assert doc["all_risk_objects"] == doc["risk_object"] == doc["normalized_risk_object"] == "srv-app01"


def test_missing_or_other_type_is_strict():
    assert M.mask_doc({"risk_object": "mwong_ops"}, C)["risk_object"] != "mwong_ops"
    assert M.mask_doc({"risk_object": "mwong_ops", "risk_object_type": "other"}, C)["risk_object"] != "mwong_ops"
    assert M.mask_doc({"risk_object": "mwong_ops", "risk_object_type": "users"}, C)["risk_object"] != "mwong_ops"
    # entity without entity_type is not a risk object (cluster docs carry `entity`)
    assert M.mask_doc({"entity": "WEB01"}, C)["entity"] == "WEB01"


def test_sample_cap_keeps_the_type_and_no_vault_still_masks():
    row = {f"annotations.a{i:02d}": "v" for i in range(22)}
    row.update({"search_name": "ATT&CK Tactic Threshold Exceeded", "entity": "mwong_ops", "entity_type": "user",
                "zz": "1"})
    c = t.cluster_alerts([dict(sorted(row.items()))])[0]
    assert (c["entity_field"], c["entity"]) == ("user", "mwong_ops")
    assert c["samples"][0]["entity_type"] == "user"
    entry = t.build_llm_input([c], C)[0]   # autotriage: no vault
    assert "mwong_ops" not in str(entry)


def test_vault_masks_every_occurrence_and_restores_exactly():
    v = M.begin_vault(C)
    try:
        row = _rba_notable("a", "user", search_name="Risk - a rule", risk_message="a had 50 failed logins")
        doc = M.mask_doc(row, C)
        assert 'risk_object="a"' not in doc["contributing_events_search"]
        assert doc["risk_message"] != row["risk_message"]
        assert v.unmask_spl(doc["contributing_events_search"]) == row["contributing_events_search"]
        assert v.unmask_text(doc["search_name"]) == "Risk - a rule"
        assert v.unmask_text(doc["risk_message"]) == row["risk_message"]
    finally:
        M.end_vault()


def test_no_vault_masks_the_whole_document_but_not_type_names():
    doc = M.mask_doc({"risk_object": "admin", "risk_object_type": "user", "search_name": "Excessive admin logins",
                      "dest": "admin.corp.local", "note": 'match(_raw, "admin")', "subject_field": "admin"}, C)
    assert "admin" not in json.dumps({k: v for k, v in doc.items() if k != "subject_field"})
    assert doc["subject_field"] == "admin"  # a *_field names a field
    doc = M.mask_doc({"risk_object": "user", "risk_object_type": "user",
                      "drilldown_search": 'risk_object_type="user" risk_object="user"'}, C)
    assert doc["risk_object_type"] == "user"
    assert doc["drilldown_search"].startswith('risk_object_type="user" risk_object="')
    assert not doc["drilldown_search"].endswith('"user"')


def test_case_variants_restore_as_written():
    v = M.begin_vault(C)
    try:
        d = M.mask_doc({"risk_object": ["MWONG", "mwong"], "risk_object_type": "user",
                        "drilldown_search": 'x="MWONG" y="mwong" z="Mwong"'}, C)
        assert "mwong" not in d["drilldown_search"].lower().replace("m***g", "")
        assert v.unmask_spl(d["drilldown_search"]) == 'x="MWONG" y="mwong" z="Mwong"'
    finally:
        M.end_vault()


def test_absent_keys_stay_absent_and_hash_names_are_masked():
    doc = M.mask_doc({"risk_object": "svc#ops", "risk_object_type": "user"}, C)
    assert set(doc) == {"risk_object", "risk_object_type"} and doc["risk_object"] != "svc#ops"
    doc = M.mask_doc({"entity": "mwong_ops", "entity_type": " User "}, C)
    assert set(doc) == {"entity", "entity_type"} and doc["entity"] != "mwong_ops"


def test_nested_strings_get_the_echo_mask_without_a_vault():
    doc = M.mask_doc({"risk_object": "mwong_ops", "risk_object_type": "user",
                      "drilldown_searches": [{"name": "View", "search": '| search risk_object="mwong_ops"'}],
                      "detail": {"q": 'index=main src="mwong_ops"', "note": "user=mwong_ops"}}, C)
    assert "mwong_ops" not in str(doc)


def test_noise_prompt_names_risk_object_for_rba_rules():
    rba = copilot_prompts.build_noise_prompt("Risk - 24 Hour Risk Threshold Exceeded - Rule",
                                             "| tstats sum(All_Risk.calculated_risk_score) as risk_score "
                                             "from datamodel=Risk.All_Risk by All_Risk.normalized_risk_object",
                                             {"top_subjects": [{"field": "dest", "value": "srv-app01"}]})
    assert "risk_object" in rba and "RBA" in rba
    plain = copilot_prompts.build_noise_prompt("WP - x", "index=rst_wp | stats count by src", {})
    assert "RBA" not in plain


def test_other_typed_cluster_entity_is_masked_strictly():
    for row in (_rba_notable("mwong_ops", "other"),
                {"search_name": "R", "entity": "mwong_ops", "entity_type": "other", "host": SEARCH_HEAD}):
        c = t.cluster_alerts([row])[0]
        assert c["entity"] == "mwong_ops" and c["entity_field"] in ("risk_object", "entity")
        assert t.build_llm_input([c], C)[0]["entity"] != "mwong_ops"



# ------------------------------------------- re-review: no-vault documents
_U = {"risk_object": "mwong_ops", "risk_object_type": "user"}


def _no_plain(obj):
    assert "mwong_ops" not in json.dumps(obj, ensure_ascii=False).lower(), obj


def test_prose_fields_without_a_vault():
    _no_plain(M.mask_doc(dict(_U, risk_message="mwong_ops had 50 failed logins from 10.1.2.3"), C))
    _no_plain(M.mask_doc(dict(_U, risk_message=["Excessive logins by mwong_ops", "mwong_ops ran psexec"]), C))
    _no_plain(M.mask_doc({"All_Risk": dict(_U), "note": {"deep": ["seen MWONG_OPS twice"]}}, C))


def test_es87_typed_risk_object_fields():
    _no_plain(M.mask_doc({"risk_object_user": "mwong_ops", "risk_message": "mwong_ops did x"}, C))
    doc = M.mask_doc({"risk_object_system": "srv-app01", "risk_message": "srv-app01 scored 120"}, C)
    assert doc == {"risk_object_system": "srv-app01", "risk_message": "srv-app01 scored 120"}
    _no_plain(M.mask_spl_rows("index=risk | table risk_object_user", [{"risk_object_user": "mwong_ops"}], C))


def test_wildcards_and_in_lists():
    _no_plain(M.mask_doc(dict(_U, drilldown_search='index=risk risk_object="mwong_ops*"'), C))
    _no_plain(M.mask_spl('index=risk risk_object="*mwong_ops*"', C))
    out = M.mask_spl("index=risk risk_object IN (mwong_ops, \"j.chen\", srv1)", C)
    assert "mwong_ops" not in out and "j.chen" not in out and out.startswith("index=risk risk_object IN (")
    assert M.mask_spl('index=risk risk_object="*"', C) == 'index=risk risk_object="*"'


def test_other_spellings_without_a_vault():
    for extra in ('| where match(user, "^mwong_ops$")', "user\tmwong_ops", "srv1,mwong_ops,host2",
                  '{\\"q\\": \\"risk_object=\\\\\\"mwong_ops\\\\\\"\\"}',
                  json.dumps({"q": 'risk_object="mwong_ops"', "note": "by mwong_ops"})):
        _no_plain(M.mask_doc(dict(_U, blob=extra), C))
    _no_plain(M.mask_text('notable risk_object = "mwong_ops" scored 120; mwong_ops again', C))


def test_mask_shaped_real_name_is_masked_without_a_vault():
    for real in ("ab***c", "svc#ops"):
        assert M.mask_doc({"risk_object": real, "risk_object_type": "user"}, C)["risk_object"] != real


def test_autotriage_payload_has_no_plain_username_without_a_vault():
    row = {"search_name": "Risk Rule", "risk_object": "mwong_ops", "risk_object_type": "user", "risk_score": "120",
           "risk_message": "mwong_ops logged in 50 times", "orig_note": {"m": "by mwong_ops"},
           "contributing_events_search": '| search risk_object="mwong_ops*"',
           "risk_object_user": "mwong_ops", "index": "notable"}
    c = t.cluster_alerts([row])[0]
    _no_plain(t.build_llm_input([c], C))
    _no_plain(t.build_llm_input([c], M.MODE_PRIVATE))


def test_autotriage_runs_in_a_vault_and_restores_the_saved_run(monkeypatch):
    import copilot_autotriage as at
    import copilot_router
    import copilot_triage_results
    seen = {}
    monkeypatch.setattr("alert_triage_core.TRIAGE_SYSTEM_PROMPT", "S")
    monkeypatch.setattr("alert_triage_core.build_triage_prompt", lambda inp: json.dumps(inp))
    monkeypatch.setattr("copilot_config.get_masking_mode", lambda sk: "cloud")
    monkeypatch.setattr("copilot_config.load_llm_config", lambda sk: {"model": "m"})
    monkeypatch.setattr("copilot_splcheck.mark_clusters", lambda *a, **k: None)
    monkeypatch.setattr("copilot_audit.record", lambda *a, **k: None)

    def chat(sk, system, user, cfg, **k):
        seen["prompt"] = user
        tok = json.loads(user)[0]["entity"]
        return {"clusters": [{"cluster_id": "c1", "severity": "high", "priority_rank": 1,
                              "recommendation": f"Review {tok}'s logons"}]}, "requests", None
    monkeypatch.setattr(copilot_router, "chat_json", chat)
    monkeypatch.setattr(copilot_triage_results, "save_run",
                        lambda sk, name, owner, merged, summary: seen.update(merged=merged))
    at.triage_alert_rows("sk", "Risk Rule", "admin",
                         [dict(_U, search_name="Risk Rule", risk_message="mwong_ops did x")])
    assert "mwong_ops" not in seen["prompt"] and "#1" in seen["prompt"]
    assert seen["merged"][0]["recommendation"] == "Review mwong_ops's logons"
    assert M.active_vault() is None


def test_external_notify_masks_prose_without_a_vault(monkeypatch):
    import copilot_notify
    monkeypatch.setattr("copilot_config.get_masking_mode", lambda sk: "cloud")
    alert = {"signature": "Risk Rule", "entity_field": "user", "entity": "mwong_ops",
             "samples": [dict(_U, risk_message="mwong_ops had 50 failed logins")],
             "recommendation": "Disable mwong_ops now"}
    _no_plain(copilot_notify._mask_alert("sk", alert))


# ----------------------------------------------- round 3: enrichment, round trip
_ENRICHED = {"search_name": "Risk Rule", "risk_object": "srv-app01", "risk_object_type": "system",
             "risk_object_priority": "high", "risk_object_bunit": "finance", "risk_object_category": "pci",
             "urgency": "high", "severity": "high", "risk_message": "high risk on srv-app01 (finance)",
             "drilldown_search": 'index=risk risk_object_priority="high" urgency=high'}


def test_enrichment_attributes_are_not_identities():
    assert M.mask_doc(_ENRICHED, C) == _ENRICHED
    M.begin_vault(C)
    try:
        assert M.mask_doc(_ENRICHED, C) == _ENRICHED
    finally:
        M.end_vault()
    rows = M.mask_spl_rows("index=risk | stats count by risk_object risk_object_priority urgency",
                           [{"risk_object": "srv1", "risk_object_type": "system", "risk_object_priority": "high",
                             "urgency": "high", "count": "3"}], C)
    assert rows[0] == {"risk_object": "srv1", "risk_object_type": "system", "risk_object_priority": "high",
                       "urgency": "high", "count": "3"}
    assert M.mask_spl('index=risk risk_object_priority="high" risk_object_bunit=finance', C) == \
        'index=risk risk_object_priority="high" risk_object_bunit=finance'


def test_risk_object_owner_is_masked_as_a_user():
    doc = M.mask_doc(dict(_ENRICHED, risk_object_owner="mwong_ops"), C)
    assert doc["risk_object_owner"] != "mwong_ops" and doc["severity"] == "high"


def test_data_model_prefixed_names():
    row = {"All_Risk.risk_object": "mwong_ops", "All_Risk.risk_object_type": "user",
           "All_Risk.risk_object_category_concat": "privileged", "All_Risk.risk_message": "mwong_ops did x"}
    doc = M.mask_doc(row, C)
    _no_plain(doc)
    assert doc["All_Risk.risk_object_type"] == "user"
    assert doc["All_Risk.risk_object_category_concat"] == "privileged"
    row = {"All_Risk.risk_object": "srv-app01", "All_Risk.risk_object_type": "system"}
    assert M.mask_doc(row, C) == row
    assert "mwong_ops" not in M.mask_spl("| tstats count from datamodel=Risk where "
                                         'All_Risk.risk_object_user="mwong_ops"', C)


def test_vault_round_trip_keeps_spl_exact_for_short_and_keyword_names():
    spl = ('index=main sourcetype=x | eval a=1 | where risk_object_type=="system" '
           '| stats count by status, user | eval admin=1 | search user="{u}"')
    for u in ("a", "admin", "count", "status", "user", "SYSTEM"):
        v = M.begin_vault(C)
        try:
            M.mask_doc({"user": u, "risk_object": u, "risk_object_type": "user"}, C)
            llm = spl.format(u=u)
            masked = M.mask_spl(llm, C)
            assert f'search user="{u}"' not in masked, u
            assert 'risk_object_type=="system"' in masked, u   # a type, not the account SYSTEM
            assert v.unmask_spl(masked) == llm, u
        finally:
            M.end_vault()


def test_type_values_and_field_names_survive_the_known_value_pass():
    M.begin_vault(C)
    try:
        doc = M.mask_doc({"user": "SYSTEM", "risk_object": "srv1", "risk_object_type": "system",
                          "subject_field": "user", "entity_type": "system"}, C)
        assert doc["risk_object_type"] == "system" and doc["entity_type"] == "system"
        assert doc["subject_field"] == "user" and doc["user"] != "SYSTEM"
    finally:
        M.end_vault()


def test_unmask_spl_still_quotes_values_and_refuses_keywords():
    v = M.begin_vault(C)
    try:
        tok = v.token("x***e", "x | delete")
        assert v.unmask_spl(f"search index=a user={tok}") == 'search index=a user="x | delete"'
        assert v.unmask_spl(f"search index=a {tok}") == 'search index=a "x | delete"'
        kw = v.token("O*", "OR")
        assert v.unmask_spl(f"search index=a {kw} b") == 'search index=a "OR" b'
        ip = v.token("10.1.2.x", "10.1.2.3")
        assert v.unmask_spl(f'| where cidrmatch("10.0.0.0/8", {ip})') == '| where cidrmatch("10.0.0.0/8", "10.1.2.3")'
        u = v.token("j***n", "jchen")
        assert v.unmask_spl(f"search index=a user IN (bob, {u})") == 'search index=a user IN (bob, "jchen")'
    finally:
        M.end_vault()


def test_no_double_mask_of_a_short_value_without_a_vault():
    doc = M.mask_doc(_rba_notable("a", "user"), C)
    assert '"a*"' in doc["contributing_events_search"] and "a**" not in doc["contributing_events_search"]


# ----------------------------------------------- round 4: function args, *_field
def test_unmask_spl_quotes_eval_function_arguments_but_not_aggregations():
    v = M.begin_vault(C)
    try:
        u = v.token("j***n", "j.chen")
        ip = v.token("10.1.2.x", "10.1.2.3")
        for fn in ("match", "like", "mvfind", "replace", "searchmatch", "split", "coalesce"):
            assert v.unmask_spl(f"index=a | where {fn}(user, {u})") == f'index=a | where {fn}(user, "j.chen")'
        assert v.unmask_spl(f"index=a | eval x=if(isnull(src), {u}, src)") == 'index=a | eval x=if(isnull(src), "j.chen", src)'
        assert v.unmask_spl(f'index=a | eval x=case(user=="a", {u})') == 'index=a | eval x=case(user=="a", "j.chen")'
        assert v.unmask_spl(f'index=a | where cidrmatch("10.0.0.0/8", {ip})') == \
            'index=a | where cidrmatch("10.0.0.0/8", "10.1.2.3")'
        # a nested, closed call before it doesn't count; aggregations take a field
        assert v.unmask_spl(f"index=a | where match(lower(user), {u})") == 'index=a | where match(lower(user), "j.chen")'
        for agg in ("dc", "values", "count", "latest", "perc95", "p50"):
            assert v.unmask_spl(f"index=a | stats {agg}({u}) by host") == f"index=a | stats {agg}(j.chen) by host"
        assert v.unmask_spl(f"index=a | stats count by {u}") == "index=a | stats count by j.chen"
        assert v.unmask_spl(f"index=a | stats count by {v.token('-*', '-x')}") == 'index=a | stats count by "-x"'
    finally:
        M.end_vault()


def test_a_logs_own_field_key_is_data():
    M.begin_vault(C)
    try:
        doc = M.mask_doc({"user": "jchen", "custom_field": "jchen"}, C)
        assert doc["custom_field"] == doc["user"] != "jchen"
        # ours / paired *_field keys name a field and stay
        doc = M.mask_doc({"user": "jchen", "subject_field": "jchen", "x_field": "jchen", "x_value": "jchen"}, C)
        assert doc["subject_field"] == "jchen" and doc["x_field"] == "jchen" and doc["x_value"] != "jchen"
        # a type key holding something other than a type word is data too
        doc = M.mask_doc({"user": "jchen", "risk_object_type": "jchen", "note": 'risk_object_type="jchen"'}, C)
        assert "jchen" not in json.dumps(doc)
    finally:
        M.end_vault()
    _no_plain(M.mask_doc(dict(_U, custom_field="mwong_ops", note='risk_object_type="mwong_ops"'), C))
