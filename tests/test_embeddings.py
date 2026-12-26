# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""Embedding math + (de)serialization for semantic KB retrieval (#7)."""

import copilot_embeddings as emb


class TestCosine:
    def test_identical_is_one(self):
        v = [1.0, 2.0, 3.0]
        assert abs(emb.cosine(v, v) - 1.0) < 1e-9

    def test_orthogonal_is_zero(self):
        assert abs(emb.cosine([1, 0], [0, 1])) < 1e-9

    def test_opposite_is_negative(self):
        assert emb.cosine([1, 1], [-1, -1]) < 0

    def test_empty_or_mismatched_is_zero(self):
        assert emb.cosine([], [1]) == 0.0
        assert emb.cosine([1, 2], [1]) == 0.0
        assert emb.cosine([0, 0], [1, 1]) == 0.0

    def test_more_similar_ranks_higher(self):
        q = [1.0, 1.0, 0.0]
        near = [1.0, 0.9, 0.1]
        far = [0.0, 0.1, 1.0]
        assert emb.cosine(q, near) > emb.cosine(q, far)


class TestVecCodec:
    def test_roundtrip(self):
        v = [0.123456789, -1.5, 2.0]
        out = emb.decode_vec(emb.encode_vec(v))
        assert out is not None and len(out) == 3
        assert abs(out[0] - 0.123457) < 1e-6

    def test_decode_empty_is_none(self):
        assert emb.decode_vec("") is None
        assert emb.decode_vec("not json") is None

    def test_embed_empty_list_short_circuits(self):
        # no config needed for an empty input
        assert emb.embed("sk", []) == []


class TestMaxInputCharsSetting:
    def _wire(self, monkeypatch, ent):
        saved = []
        monkeypatch.setattr(emb.entity, "getEntity", lambda *a, **k: ent)
        monkeypatch.setattr(emb.entity, "setEntity", lambda e, **k: saved.append(dict(e)))
        monkeypatch.setattr(emb, "system_key", lambda sk: sk)
        monkeypatch.setattr(emb, "get_secret", lambda *a: "")
        return saved

    def test_save_only_cap_touches_nothing_else(self, monkeypatch):
        saved = self._wire(monkeypatch, {"model": "m", "max_input_chars": "8000"})
        emb.save_config("sk", {"max_input_chars": " 500 "})
        assert saved == [{"model": "m", "max_input_chars": "500"}]
        assert emb.read_settings("sk")["max_input_chars"] == "500"

    def test_blank_resets_to_default(self, monkeypatch):
        saved = self._wire(monkeypatch, {})
        emb.save_config("sk", {"max_input_chars": ""})
        assert saved[0]["max_input_chars"] == ""
        assert emb.read_settings("sk")["max_input_chars"] == "8000"

    def test_invalid_rejected_before_write(self, monkeypatch):
        from copilot_coded import CodedValueError
        saved = self._wire(monkeypatch, {})
        for bad in ("0", "-5", "abc", "1.5", "100001"):
            try:
                emb.save_config("sk", {"max_input_chars": bad})
            except CodedValueError as e:
                assert e.code == "embeddings_max_chars_invalid"
            else:
                raise AssertionError(bad)
        assert saved == []
        emb.save_config("sk", {"max_input_chars": "100000"})
        assert len(saved) == 1

    def _handler_save(self, monkeypatch, data):
        import copilot_settings_handler as H
        sent = []
        monkeypatch.setattr(emb, "save_config", lambda sk, f: sent.append(f))
        monkeypatch.setattr(emb, "read_settings", lambda sk: {})
        h = H.CopilotSettingsHandler.__new__(H.CopilotSettingsHandler)
        h.getSessionKey = lambda: "sk"
        h.callerArgs = type("A", (), {"data": data})()
        h._handle_embeddings_save({"result": type("R", (), {"append": lambda *a: None})()})
        return sent[0]["max_input_chars"]

    def test_handler_blank_field_resets(self, monkeypatch):
        # splunk admin.py turns an empty form value into None
        assert self._handler_save(monkeypatch, {"max_input_chars": [None]}) == ""
        assert self._handler_save(monkeypatch, {}) is None
        assert self._handler_save(monkeypatch, {"max_input_chars": ["500"]}) == "500"

    def test_handler_declares_max_input_chars(self):
        # splunkd 400s any arg not in supportedArgs before the handler runs
        import copilot_settings_handler as H
        args = []
        h = H.CopilotSettingsHandler.__new__(H.CopilotSettingsHandler)
        h.supportedArgs = type("S", (), {"addOptArg": lambda self, a: args.append(a)})()
        h.setup()
        for k in ("op", "model", "base_url", "api_key", "dims", "max_input_chars", "enabled"):
            assert k in args, k
