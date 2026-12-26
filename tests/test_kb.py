# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Knowledge-base chunking (sliding window) + keyword retrieval scoring."""

import pytest

import copilot_kb as kb


class TestChunking:
    def test_empty(self):
        assert kb._chunk("   ") == []

    def test_short_para_single_chunk(self):
        assert kb._chunk("hello world") == ["hello world"]

    def test_paragraph_split_on_blank_lines(self):
        assert kb._chunk("para one\n\npara two") == ["para one", "para two"]

    def test_long_para_sliding_window_with_overlap(self):
        text = "A" * 1000
        chunks = kb._chunk(text)
        # window 600, step = 600-100 = 500 -> slices [0:600] and [500:1000]
        assert [len(c) for c in chunks] == [600, 500]
        # the 100-char overlap region is shared between adjacent chunks
        assert chunks[0][-100:] == chunks[1][:100]

    def test_respects_max_chunks(self):
        text = "\n\n".join(["para"] * (kb.MAX_CHUNKS_PER_DOC + 50))
        assert len(kb._chunk(text)) <= kb.MAX_CHUNKS_PER_DOC


class TestTokens:
    def test_stopwords_filtered(self):
        toks = kb._tokens("the quick brown fox")
        assert "the" not in toks
        assert "quick" in toks and "brown" in toks

    def test_cjk_characters_tokenized(self):
        toks = kb._tokens("数据外泄检测")
        assert "数" in toks and "据" in toks


class TestRetrieve:
    def _rows(self):
        return [
            {"title": "Exfil runbook", "text": "detecting data exfiltration over dns tunneling"},
            {"title": "Brute force", "text": "many failed login attempts from one source ip"},
            {"title": "Empty", "text": ""},
        ]

    def test_returns_best_match_first(self, monkeypatch):
        monkeypatch.setattr(kb, "_query_all", lambda *a, **k: self._rows())
        hits = kb.retrieve("sk", "failed login source ip", k=2)
        assert hits
        assert hits[0]["title"] == "Brute force"
        assert "score" in hits[0]

    def test_no_overlap_returns_nothing(self, monkeypatch):
        monkeypatch.setattr(kb, "_query_all", lambda *a, **k: self._rows())
        assert kb.retrieve("sk", "completely unrelated zzzzz", k=3) == []

    def test_empty_query_returns_nothing(self, monkeypatch):
        monkeypatch.setattr(kb, "_query_all", lambda *a, **k: self._rows())
        assert kb.retrieve("sk", "", k=3) == []

    def test_k_limit_respected(self, monkeypatch):
        monkeypatch.setattr(kb, "_query_all", lambda *a, **k: self._rows())
        hits = kb.retrieve("sk", "data login ip source detection", k=1)
        assert len(hits) <= 1

    def test_dim_mismatch_falls_back_to_keyword(self, monkeypatch):
        # embedding model changed: query vec is dim-3, stored chunk vec is dim-2.
        # cosine would score 0.0 (looks unrelated); retrieve must fall back to
        # keyword scoring and still surface the matching chunk, not drop it.
        import copilot_embeddings as emb
        rows = [{"title": "Brute force", "text": "many failed login attempts from one source ip",
                 "vec": "[0.1, 0.2]"}]
        monkeypatch.setattr(kb, "_query_all", lambda *a, **k: rows)
        monkeypatch.setattr(emb, "config", lambda sk: {"mask_mode": "cloud"})
        monkeypatch.setattr(emb, "embed", lambda sk, texts, cfg=None: [[1.0, 2.0, 3.0]])
        hits = kb.retrieve("sk", "failed login source ip", k=2)
        assert hits and hits[0]["title"] == "Brute force"


class TestReferenceBlock:
    def test_empty_hits_empty_block(self):
        assert kb.reference_block([], "cloud") == ""

    def test_formats_hits(self):
        block = kb.reference_block([{"title": "T", "text": "body", "score": 1.0}], "cloud")
        assert "Reference materials" in block
        assert "[T] body" in block


class TestStoreWriteFailures:
    """add_doc POSTs one chunk at a time with no transaction. Regression tests
    for the 'phantom success' fix: when every write fails the caller MUST see an
    error, and when only some fail the reported chunk count must be the number
    actually persisted — not the number attempted."""

    def _no_embeddings(self, monkeypatch):
        import copilot_embeddings as emb
        monkeypatch.setattr(emb, "config", lambda sk: None)
        monkeypatch.setattr(emb, "embed", lambda sk, texts, cfg=None: None)

    def test_total_write_failure_raises_instead_of_reporting_success(self, monkeypatch):
        self._no_embeddings(monkeypatch)

        def dead_kv(*a, **k):
            raise RuntimeError("KV store is down")

        monkeypatch.setattr(kb.rest, "simpleRequest", dead_kv)
        with pytest.raises(RuntimeError, match="no chunks saved"):
            kb.add_doc("sk", "runbook", "para one\n\npara two", "alice")

    def test_partial_write_reports_only_what_persisted(self, monkeypatch):
        self._no_embeddings(monkeypatch)
        calls = {"n": 0}

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] > 1:
                raise RuntimeError("KV store died mid-document")
            return None, "{}"

        monkeypatch.setattr(kb.rest, "simpleRequest", flaky)
        doc_id, saved = kb.add_doc("sk", "runbook", "one\n\ntwo\n\nthree", "alice")
        assert doc_id
        assert saved == 1, "reported more chunks than were actually stored"

    def test_empty_document_is_not_stored_at_all(self, monkeypatch):
        self._no_embeddings(monkeypatch)
        monkeypatch.setattr(kb.rest, "simpleRequest",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not write")))
        assert kb.add_doc("sk", "t", "   ", "alice") == (None, 0)
