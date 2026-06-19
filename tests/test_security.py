from secret_watcher.security import fingerprint, mask_secret


def test_mask_keeps_prefix_and_suffix_only():
    raw = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789AB"
    masked = mask_secret(raw)
    assert masked.startswith("sk-ant-")
    assert masked.endswith(raw[-4:])
    assert "…" in masked
    # The bulk of the secret must not survive masking.
    assert "abcdefghij" not in masked


def test_mask_short_value_fully_masked():
    assert mask_secret("abc") == "***"
    assert set(mask_secret("123456")) == {"*"}


def test_mask_empty():
    assert mask_secret("") == ""


def test_fingerprint_is_stable_and_one_way():
    raw = "AKIAIOSFODNN7EXAMPLE"
    fp1 = fingerprint(raw)
    fp2 = fingerprint("  " + raw + "  ")  # stripped → same
    assert fp1 == fp2
    assert len(fp1) == 64
    assert raw not in fp1


def test_fingerprint_differs_per_secret():
    assert fingerprint("secret-a") != fingerprint("secret-b")
