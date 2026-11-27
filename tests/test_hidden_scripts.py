"""Scripts XOR-encrypted with a key kept in the engine library and shipped under ordinary names.

The shape of a real Cocos Creator 3.8 game: main.js, application.js, every bundle's index.js and
its settings.json, configs and images all start with the signature and are XORed with a 12-plus
byte key. Nothing is called .jsc, the key is too long for the known-plaintext attack, and the
files' lengths aren't word-aligned the way XXTEA's are.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from coconuts import extract, statickeys
from coconuts.ciphers import detect_signature_prefix, looks_like_script, unpack_payload, xor_decrypt
from coconuts.extract import (
    choose_signature,
    collect_scripts,
    extract_offline,
    find_xor_key,
    with_signed_assets,
)
from coconuts.statickeys import _xor_plain_ok, recover_xor_key_static, xor_sign_ladder

from .conftest import (
    CREATOR_MODULES,
    CREATOR_OTHERS,
    LUAJIT_CHUNK,
    SIGN,
    XOR_KEY,
    asset_source,
    encrypt_asset,
    write_asset_dir,
    xor_asset,
)

PLAIN = {**CREATOR_MODULES, **CREATOR_OTHERS}


@pytest.fixture
def no_external_readers(monkeypatch: pytest.MonkeyPatch) -> None:
    """The candidate strings come from the fake library's bytes alone: no radare2, no arm64 scan."""
    monkeypatch.setattr(statickeys, "extract_r2_priority_keys", lambda *a, **k: [])
    monkeypatch.setattr(statickeys, "find_key_and_sign", lambda *a, **k: [])


def engine_lib(tmp_path: Path, key: bytes = XOR_KEY) -> str:
    """A fake engine library holding the key among other strings, as .rodata does."""
    path = tmp_path / "libcocos.so"
    path.write_bytes(b"\0".join([b"padding", b"C:/game/native/cocos/x.cpp", key, b"main.js",
                                 b"jsb-adapter/web-adapter.js", b"another-string"]) + b"\0")
    return str(path)


def encrypted(names=PLAIN) -> dict[str, bytes]:
    return {rel: xor_asset(PLAIN[rel]) for rel in names}


def test_the_fixture_is_shaped_like_the_real_game() -> None:
    """What the rest relies on: mixed lengths mod 4, and a key the known-plaintext attack can't
    reach (its longest known header shared with these files is far below twice the key)."""
    assert len({len(blob) % 4 for blob in encrypted().values()}) > 1
    assert len(XOR_KEY) > 8


class TestSignatureOfXorFiles:
    def test_the_signature_survives_files_of_any_length(self) -> None:
        """The 4-byte alignment rule is XXTEA's. Applied to XOR files it trimmed the signature
        away to nothing, and then no key could decrypt anything."""
        assert detect_signature_prefix(list(encrypted().values())) == SIGN

    def test_xxtea_files_are_still_trimmed_to_a_word(self) -> None:
        """Same-length-mod-4 files keep the rule: there the trim is what drops a ciphertext byte
        that happened to match."""
        samples = [encrypt_asset(LUAJIT_CHUNK), encrypt_asset(LUAJIT_CHUNK + b"\x01")]
        assert detect_signature_prefix(samples) == SIGN

    def test_an_xor_search_gets_the_signature_untrimmed(self) -> None:
        """Two XOR files whose lengths happen to agree mod 4 satisfy XXTEA's rule, which then
        cuts into the signature; the XOR search asks for the prefix without it."""
        samples = [SIGN + b"\x01\x02\x03\x04\x05\x06\x07", SIGN + b"\x11\x12\x13"]
        assert detect_signature_prefix(samples) == SIGN[:4]   # 12 and 8 bytes: whole words left
        assert detect_signature_prefix(samples, word_aligned=False) == SIGN


class TestCollection:
    def test_scripts_under_ordinary_names_are_found_by_signature(self, tmp_path: Path, kind: str) -> None:
        src = asset_source(tmp_path, kind, {**encrypted(), "version.manifest": b'{"version":"1"}',
                                            "audio/a.mp3": b"ID3\x03" + b"\0" * 64})
        assert collect_scripts([src]) == {}   # nothing is called .jsc / .luac / .lua
        found = with_signed_assets([src], {})
        assert set(found) == set(PLAIN)

    def test_enough_scripts_by_name_need_no_scan(self, tmp_path: Path) -> None:
        by_name = {"a.jsc": xor_asset(CREATOR_MODULES["application.js"]),
                   "b.jsc": xor_asset(CREATOR_OTHERS["main.js"])}
        src = write_asset_dir(tmp_path / "game", {**by_name, "main.js": xor_asset(PLAIN["main.js"])})
        assert with_signed_assets([src], by_name) == by_name   # extract_offline scans later

    def test_a_given_signature_is_used_for_the_scan(self, tmp_path: Path) -> None:
        src = write_asset_dir(tmp_path / "game", {"main.js": xor_asset(PLAIN["main.js"])})
        assert set(with_signed_assets([src], {}, forced_sign=SIGN)) == {"main.js"}


class TestXorPlaintextCheck:
    def test_a_wrong_ascii_key_still_gives_utf8(self) -> None:
        """Why the XOR search can't use looks_like_script: ASCII XOR ASCII is ASCII."""
        wrong = xor_decrypt(xor_decrypt(PLAIN["main.js"], XOR_KEY), b"mutiny.98351")
        assert looks_like_script(*unpack_payload(wrong))
        assert not _xor_plain_ok(wrong)

    @pytest.mark.parametrize("rel", sorted(PLAIN))
    def test_every_real_plaintext_passes(self, rel: str) -> None:
        assert _xor_plain_ok(PLAIN[rel])


@pytest.mark.usefixtures("no_external_readers")
class TestKeyFromTheLibrary:
    def test_the_key_is_found_as_it_is(self, tmp_path: Path) -> None:
        """Unpadded: an XXTEA candidate is zero-padded to 16 bytes, an XOR key must not be."""
        assert recover_xor_key_static(engine_lib(tmp_path), encrypted(), signs=[SIGN]) == (XOR_KEY, SIGN)

    def test_an_image_sample_is_recognised(self, tmp_path: Path) -> None:
        """The smallest files are the samples, and in a game like this one can be a PNG."""
        entries = encrypted(["assets/main/native/ab/abcdef.png", "main.js"])
        assert recover_xor_key_static(engine_lib(tmp_path), entries, signs=[SIGN]) == (XOR_KEY, SIGN)

    def test_no_key_in_the_library_finds_nothing(self, tmp_path: Path) -> None:
        assert recover_xor_key_static(engine_lib(tmp_path, b"not-the-key"), encrypted(),
                                      signs=[SIGN]) is None

    def test_xxtea_files_find_no_xor_key(self, tmp_path: Path) -> None:
        entries = {"a.jsc": encrypt_asset(PLAIN["main.js"]),
                   "b.jsc": encrypt_asset(PLAIN["application.js"])}
        assert recover_xor_key_static(engine_lib(tmp_path), entries, signs=[SIGN]) is None

    def test_a_guess_that_runs_into_shared_ciphertext_is_cut_back(self, tmp_path: Path) -> None:
        """Every module starts 'System.register(', so under XOR they share their first
        ciphertext bytes too and the guessed signature runs past the real one -- here by exactly
        one key length, which lines the key up again: tried longest first, it "decrypted" to
        the modules minus 'System.regis'."""
        entries = encrypted(CREATOR_MODULES)
        guess = detect_signature_prefix(list(entries.values()))
        assert guess.startswith(SIGN) and len(guess) > len(SIGN)
        signs = xor_sign_ladder(guess, entries, for_known_plaintext=False)
        assert recover_xor_key_static(engine_lib(tmp_path), entries, signs=signs) == (XOR_KEY, SIGN)

    def test_the_library_search_keeps_the_guess_for_xxtea(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """XXTEA files whose first ciphertext byte agrees by chance: the word trim drops it from
        the guess, and the XOR search must not put it back. Ranked under another signature the
        candidate list misses the cache, and the XXTEA search after it builds it again, radare2
        and all."""
        entries = {f"{i}.jsc": SIGN + b"\x9a" + bytes(0x80 | (i * 37 + j * 11) & 0x7f for j in range(15))
                   for i in range(3)}
        sign = choose_signature(None, entries)
        assert sign == SIGN
        seen: list[list[bytes]] = []
        monkeypatch.setattr(extract, "recover_xor_key_static",
                            lambda _lib, _entries, signs, abort_event=None: seen.append(list(signs)))
        find_xor_key(entries, sign, guessed=True, lib_path="libcocos.so")
        assert seen == [[SIGN]]

    def test_the_ladder_is_not_climbed_for_xxtea(self) -> None:
        """Each extra signature multiplies the library search; ciphertext that isn't XOR over
        text doesn't get them."""
        entries = {"a.jsc": encrypt_asset(PLAIN["main.js"]),
                   "b.jsc": encrypt_asset(PLAIN["application.js"])}
        assert xor_sign_ladder(SIGN, entries, for_known_plaintext=False) == [SIGN]
        assert xor_sign_ladder(SIGN, entries, for_known_plaintext=True)[-1] == b""


@pytest.mark.usefixtures("no_external_readers")
class TestEndToEnd:
    def test_everything_is_decrypted(self, tmp_path: Path, kind: str) -> None:
        src = asset_source(tmp_path, kind, {**encrypted(), "version.manifest": b'{"version":"1"}'})
        out = tmp_path / "out"
        assert extract_offline([src], None, engine_lib(tmp_path), str(out)) == len(PLAIN)
        for rel, blob in PLAIN.items():
            assert (out / rel).read_bytes() == blob, rel

    def test_modules_alone_are_decrypted_with_the_real_signature(self, tmp_path: Path) -> None:
        """Only System.register modules: the guessed signature is too long, and the rescan with
        the real one finds nothing more but must not lose anything either."""
        src = write_asset_dir(tmp_path / "game", encrypted(CREATOR_MODULES))
        out = tmp_path / "out"
        assert extract_offline([src], None, engine_lib(tmp_path), str(out)) == len(CREATOR_MODULES)
        for rel in CREATOR_MODULES:
            assert (out / rel).read_bytes() == PLAIN[rel]
