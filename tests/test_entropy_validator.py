from secret_watcher.validators.entropy_validator import analyse, shannon_entropy


def test_entropy_of_uniform_string_is_low():
    assert shannon_entropy("aaaaaaaa") == 0.0


def test_entropy_increases_with_variety():
    low = shannon_entropy("aaaabbbb")
    high = shannon_entropy("abcdefgh")
    assert high > low


def test_high_entropy_base64_flagged():
    value = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
    result = analyse(value, min_length=20, base64_threshold=4.0, hex_threshold=3.0)
    assert result.high_entropy is True
    assert result.score > 0.5
    assert result.charset == "base64"


def test_short_string_not_scored():
    result = analyse("abc", min_length=20)
    assert result.high_entropy is False
    assert result.score == 0.0


def test_hex_charset_detected():
    value = "deadbeefdeadbeefdeadbeefdeadbeef"
    result = analyse(value, min_length=20, hex_threshold=3.0)
    assert result.charset == "hex"
