"""Static resolver/verifier for the UnlockerIsland pattern offsets.

Mirrors the runtime resolvers in src/Snap.Hutao.Remastered.UnlockerIsland/hook/Hooks.cpp
(ResolveOffsetsFromPatterns, ScanPlayerDiveMosaic, ResolveCatherineOffsetsFromPatterns,
ResolveLegacyPaimonMenuOffsetsFromPatterns) so a new game executable can be checked
without injecting the DLL.

Usage:
  python island-offsets.py resolve EXE [--client cn|os] [--json OUT]
  python island-offsets.py verify EXE --baseline BASELINE.json

Requires pefile (pip install pefile). Read-only: never modifies the executable.
"""
import argparse
import bisect
import hashlib
import json
import os
import pathlib
import re
import struct
import sys

import pefile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ISLAND_SRC = REPO_ROOT / "src" / "Snap.Hutao.Remastered.UnlockerIsland"
CONSTANTS_CPP = ISLAND_SRC / "Constants.cpp"

PATTERN_RE = re.compile(r'std::string\s+(\w+)\s*=\s*"([^"]+)"\s*;')


def load_patterns(path=CONSTANTS_CPP):
    patterns = {}
    text = pathlib.Path(path).read_text(encoding="utf-8-sig")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        match = PATTERN_RE.search(stripped)
        if match:
            patterns[match.group(1)] = match.group(2)
    return patterns


def parse_pattern(signature):
    out = []
    for token in signature.split():
        if token in ("?", "??"):
            out.append(-1)
            continue
        try:
            out.append(int(token, 16))
        except ValueError:
            out.append(-1)
    return out


class Image:
    def __init__(self, exe):
        self.exe = str(exe)
        self.pe = pefile.PE(self.exe, fast_load=True)
        self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]])
        self.size_of_image = self.pe.OPTIONAL_HEADER.SizeOfImage
        self.image = bytearray(self.size_of_image)
        self.regions = []
        for section in self.pe.sections:
            name = section.Name.rstrip(b"\x00").decode(errors="replace")
            va = section.VirtualAddress
            raw_size = section.SizeOfRawData
            virtual_size = section.Misc_VirtualSize
            data = section.get_data()
            if not data or raw_size == 0:
                continue
            limit = min(len(data), virtual_size) if virtual_size else len(data)
            if limit <= 0:
                continue
            self.image[va:va + limit] = data[:limit]
            self.regions.append((va, limit, name, section.Characteristics))
        self.image = bytes(self.image)
        self.runtime_functions = self._load_runtime_functions()
        self.runtime_begins = [entry[0] for entry in self.runtime_functions]
        with open(self.exe, "rb") as handle:
            self.sha256 = hashlib.sha256(handle.read()).hexdigest()
        self.file_size = os.path.getsize(self.exe)
        self.is_oversea = "genshinimpact.exe" in os.path.basename(self.exe).lower()

    def _load_runtime_functions(self):
        # RtlLookupFunctionEntry reads the EXCEPTION directory, not the .pdata section bytes.
        directory = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if directory.VirtualAddress == 0 or directory.Size < 12:
            return []
        raw = self.pe.get_data(directory.VirtualAddress, directory.Size)
        count = len(raw) // 12
        entries = [struct.unpack_from("<III", raw, i * 12) for i in range(count)]
        entries.sort()
        return entries

    def lookup_runtime_function(self, rva):
        index = bisect.bisect_right(self.runtime_begins, rva) - 1
        if index < 0:
            return None
        begin, end, unwind = self.runtime_functions[index]
        if begin <= rva < end:
            return (begin, end, unwind)
        return None

    def u32(self, rva):
        return struct.unpack_from("<I", self.image, rva)[0]

    def i32(self, rva):
        return struct.unpack_from("<i", self.image, rva)[0]

    def find_all(self, signature, limit=1000):
        pattern = parse_pattern(signature) if isinstance(signature, str) else signature
        length = len(pattern)
        if length == 0:
            return []
        chunks = []
        i = 0
        while i < length:
            if pattern[i] == -1:
                i += 1
                continue
            j = i
            while j < length and pattern[j] != -1:
                j += 1
            chunks.append((i, j - i))
            i = j
        if not chunks:
            return []
        offset, chunk_len = max(chunks, key=lambda item: item[1])
        anchor = bytes(pattern[offset:offset + chunk_len])
        hits = []
        for va, length_region, _name, _chars in self.regions:
            data = self.image[va:va + length_region]
            position = 0
            while True:
                index = data.find(anchor, position)
                if index < 0:
                    break
                start = index - offset
                position = index + 1
                if start < 0 or start + length > len(data):
                    continue
                if any(pattern[k] != -1 and data[start + k] != pattern[k] for k in range(length)):
                    continue
                hits.append(va + start)
                if len(hits) >= limit:
                    return hits
        return hits


def resolve_relative(image, instruction_rva, offset=1, instr_size=5):
    return instruction_rva + instr_size + image.i32(instruction_rva + offset)


def match_ui_entry_config_access(image, access_rva):
    code = image.image[access_rva:access_rva + 38]
    if len(code) < 38:
        return None
    if code[0:3] != b"\x48\x8B\x05":
        return None
    if code[7:10] != b"\x48\x8B\x80":
        return None
    test = 14
    if code[test:test + 5] == b"\x48\x83\x78\x10\x00":
        test += 2
    elif code[test:test + 3] != b"\x48\x85\xC0":
        return None
    mov = test + 3
    if code[mov] == 0x74:
        mov += 2
    elif code[mov] == 0x0F and code[mov + 1] == 0x84:
        mov += 6
    else:
        return None
    if code[mov:mov + 5] == b"\x48\x83\x78\x10\x00":
        mov += 5
        if code[mov] == 0x74:
            mov += 2
        elif code[mov] == 0x0F and code[mov + 1] == 0x84:
            mov += 6
        else:
            return None
    if code[mov] not in (0x48, 0x4C) or code[mov + 1] != 0x8B or (code[mov + 2] & 0xC7) != 0x40:
        return None
    entry = code[mov + 3]
    return (access_rva, entry)


class Resolver:
    def __init__(self, image, patterns):
        self.image = image
        self.patterns = patterns
        self.hits = {}
        self.offsets = {}
        self.aux = {}

    def pattern_hits(self, name):
        if name not in self.hits:
            if name not in self.patterns:
                raise KeyError("unknown pattern: " + name)
            self.hits[name] = self.image.find_all(self.patterns[name])
        return self.hits[name]

    def scan(self, name):
        hits = self.pattern_hits(name)
        return hits[0] if hits else None

    def scan_cn_os(self, cn_name, os_name):
        return self.scan(os_name if self.image.is_oversea else cn_name)

    def scan_direct(self, field, cn_name, os_name=None):
        hit = self.scan(cn_name) if os_name is None else self.scan_cn_os(cn_name, os_name)
        self.offsets[field] = hit

    def scan_input_switch(self, field, cn_name, os_name, call_offset):
        site = self.scan_cn_os(cn_name, os_name)
        if site is None:
            self.offsets[field] = None
            return
        target = resolve_relative(self.image, site + call_offset)
        fields = resolve_relative(self.image, site, 3, 7)
        instance_offset = self.image.u32(site + 10)
        self.offsets[field] = target
        self.offsets.setdefault("_meta", {})[field] = {
            "site": site,
            "staticFields": fields,
            "instanceOffset": instance_offset,
        }

    def scan_rel(self, field, name):
        hit = self.scan(name)
        self.offsets[field] = None if hit is None else resolve_relative(self.image, hit)

    def scan_player_dive_mosaic(self):
        caller = self.scan_cn_os("PlayerDiveMosaicPattern", "PlayerDiveMosaicPatternOversea")
        display_effect = self.scan("DisplayEffectPattern")
        if caller is None or display_effect is None:
            return None
        runtime_function = self.image.lookup_runtime_function(caller)
        if runtime_function is None or runtime_function[0] != caller:
            return None
        begin, end, _unwind = runtime_function
        last_call = None
        for rva in range(begin, end - 4):
            if self.image.image[rva] == 0xE8 and resolve_relative(self.image, rva) == display_effect:
                last_call = rva
        return last_call

    def find_resin_list_field_offset(self, function_rva):
        code = self.image.image[function_rva:function_rva + 0x60]
        for i in range(0, 0x60 - 12 + 1):
            if (code[i:i + 3] == b"\x48\x8B\x8E"
                    and code[i + 7:i + 10] == b"\x48\x85\xC9"
                    and (code[i + 10] == 0x74 or (code[i + 10] == 0x0F and code[i + 11] == 0x84))):
                return struct.unpack_from("<I", code, i + 3)[0]
        return 0

    def find_dialogue_cooldown_jump(self, function_rva):
        code = self.image.image[function_rva:function_rva + 0x60]
        for i in range(0, 0x60 - 9 + 1):
            if code[i] != 0x0F or code[i + 1] != 0x2E or (code[i + 2] & 0xC0) != 0x80:
                continue
            if code[i + 7] == 0x76 or (code[i + 7] == 0x0F and code[i + 8] == 0x86):
                return function_rva + i + 7
        return None

    def try_resolve_ui_entry_config(self, function_rva):
        for offset in range(0, 0x600 - 38 + 1):
            match = match_ui_entry_config_access(self.image, function_rva + offset)
            if match is None:
                continue
            access, entry = match
            block = resolve_relative(self.image, access, 3, 7)
            if block <= 0 or block > 0x40000000:
                continue
            field = self.image.u32(access + 10)
            if field == 0:
                continue
            return {"accessOffset": offset, "staticBlock": block, "staticField": field, "entryConfigs": entry}
        return None

    def resolve_all(self):
        direct = [
            ("SetFov", "SetFovPattern", None),
            ("QuestBanner", "SetupQuestBannerPattern", "SetupQuestBannerPatternOversea"),
            ("FindObject", "FindGameObjectPattern", None),
            ("ObjectActive", "SetActivePattern", None),
            ("IsObjectActive", "IsActivePattern", None),
            ("SetUid", "SetUIDPattern", None),
            ("SetWaterMaskUID", "SetWaterMaskUIDPattern", None),
            ("SetupPlayerProfilePage", "SetupPlayerProfilePagePattern", None),
            ("CameraMove", "EventCameraMovePattern", None),
            ("DamageText", "ShowOneDamageTextExPattern", None),
            ("FindString", "FindStringPattern", None),
            ("CombineEntryPartner", "CraftEntryPartnerPattern", "CraftEntryPartnerPatternOversea"),
            ("CombineEntry", "CraftEntryPattern", None),
            ("CheckEnter", "CheckCanEnterPattern", None),
            ("OpenTeamAdvanced", "OpenTeamPageAccordinglyPattern", None),
            ("OpenTeam", "OpenTeamPattern", None),
            ("GetName", "GetNamePattern", None),
            ("GameUpdate", "GameUpdatePattern", None),
            ("InLevelClockPageOkButtonClicked", "InLevelClockPageOkButtonClickedPattern", "InLevelClockPageOkButtonClickedPatternOversea"),
            ("InLevelClockPageCloseButtonClicked", "InLevelClockPageCloseButtonClickedPattern", "InLevelClockPageCloseButtonClickedPatternOversea"),
            ("GetComponent", "GetComponentPattern", None),
            ("AvatarPaimonAppear", "AvatarPaimonAppearPattern", None),
            ("AvatarPaimonDisappear", "AvatarPaimonDisappearPattern", None),
            ("PlayerPerspective", "PlayerPerspectivePattern", None),
            ("SetText", "SetTextPattern", None),
            ("SetFog", "DisplayFogPattern", None),
            ("SetupResinList", "SetupResinListPattern", None),
            ("CheckCanOpenMap", "CheckCanOpenMapPattern", None),
        ]
        for field, cn_name, os_name in direct:
            self.scan_direct(field, cn_name, os_name)
        self.scan_input_switch("TouchInput", "SwitchInputDeviceToTouchScreenPattern", "SwitchInputDeviceToTouchScreenPatternOversea", 28)
        self.scan_input_switch("KeyboardMouseInput", "SwitchInputDeviceToKeyboardPattern", "SwitchInputDeviceToKeyboardPatternOversea", 31)
        self.scan_input_switch("JoypadInput", "SwitchInputDeviceToJoypadPattern", "SwitchInputDeviceToJoypadPatternOversea", 31)
        self.scan_rel("GetFps", "GetFrameCountPattern")
        self.scan_rel("SetFps", "SetFrameCountPattern")
        self.offsets["PlayerDiveMosaic"] = self.scan_player_dive_mosaic()

        close_page_caller = self.scan("ClosePageCallerPattern")
        self.offsets["ClosePage"] = None if close_page_caller is None else self.image.u32(close_page_caller + 0x23)

        fast_skip_talk = self.scan("FastSkipTalkPattern")
        self.offsets["FastSkipTalk"] = None if fast_skip_talk is None else self.find_dialogue_cooldown_jump(fast_skip_talk)

        setup_resin_list = self.offsets.get("SetupResinList")
        self.offsets["ResinList"] = None if setup_resin_list is None else self.find_resin_list_field_offset(setup_resin_list)

        catherine = [
            ("CatherineEntry", "CatherineEntryPattern", "CatherineEntryPatternOversea"),
            ("CatherineOpenDialog", "CatherineOpenDialogPattern", "CatherineOpenDialogPatternOversea"),
            ("CatherineDialogCtor", "CatherineDialogCtorPattern", "CatherineDialogCtorPatternOversea"),
            ("ExplorationEntry", "ExplorationEntryPattern", "ExplorationEntryPatternOversea"),
        ]
        for field, cn_name, os_name in catherine:
            hit = self.scan(cn_name)
            if hit is None:
                hit = self.scan(os_name)
            self.offsets[field] = hit

        setup_paimon_config = self.scan("SetupPaimonConfigPattern")
        self.offsets["SetupPaimonConfig"] = setup_paimon_config
        self.offsets["UIEntryConfigStaticBlock"] = None
        self.offsets["UIEntryConfigStaticField"] = None
        self.offsets["UIEntryConfigEntryConfigs"] = None
        if setup_paimon_config is not None:
            ui_entry = self.try_resolve_ui_entry_config(setup_paimon_config)
            if ui_entry is not None:
                self.offsets["UIEntryConfigStaticBlock"] = ui_entry["staticBlock"]
                self.offsets["UIEntryConfigStaticField"] = ui_entry["staticField"]
                self.offsets["UIEntryConfigEntryConfigs"] = ui_entry["entryConfigs"]
                self.offsets.setdefault("_meta", {})["UIEntryConfig"] = ui_entry
            else:
                # Mirrors ResolveLegacyPaimonMenuOffsetsFromPatterns: feature disabled on failure.
                self.offsets["SetupPaimonConfig"] = None

        self.resolve_aux()
        return self.offsets

    def resolve_aux(self):
        # Values resolved outside HookFunctionOffsets: InLevelClockPageSpeedUp scans
        # ClosePage directly, DisplayPaimon resolves the ActorManager call site in UnityUtils.cpp.
        aux = self.aux
        aux["InLevelClockPageClosePage"] = self.scan("InLevelClockPageClosePagePattern")
        if self.image.is_oversea:
            site = self.scan("ActorManagerAccessPatternOversea")
            aux["ActorManagerSite"] = site
            if site is not None:
                aux["ActorManagerGlobal"] = resolve_relative(self.image, site, 3, 7)
                aux["ActorManagerOffset"] = self.image.u32(site + 10)
            aux["GetPaimonEntity"] = self.scan("GetPaimonEntityPatternOversea")
            aux["GetActorByEntity"] = self.scan("GetActorByEntityPattern")
        else:
            site = self.scan("ActorManagerGetGlobalActorCallPattern")
            aux["ActorManagerSite"] = site
            if site is not None:
                aux["ActorManagerGlobal"] = resolve_relative(self.image, site, 3, 7)
                aux["ActorManagerOffset"] = self.image.u32(site + 19)
                aux["GetGlobalActor"] = resolve_relative(self.image, site + 28)


def hex_or_none(value):
    return None if value is None else "0x%X" % value


def build_report(image, resolver):
    offsets = {key: value for key, value in resolver.offsets.items() if not key.startswith("_")}
    meta = resolver.offsets.get("_meta", {})
    pattern_stats = {}
    for name, hits in sorted(resolver.hits.items()):
        pattern_stats[name] = {"count": len(hits), "first": hex_or_none(hits[0]) if hits else None}
    aux = {key: (hex_or_none(value) if isinstance(value, int) or value is None else value) for key, value in sorted(resolver.aux.items())}
    return {
        "tool": "scripts/island-offsets.py",
        "exe": {
            "path": image.exe,
            "sha256": image.sha256,
            "size": image.file_size,
            "client": "os" if image.is_oversea else "cn",
        },
        "offsets": {key: (hex_or_none(value) if isinstance(value, int) or value is None else value) for key, value in sorted(offsets.items())},
        "aux": aux,
        "patternHits": pattern_stats,
        "meta": meta,
    }


def cmd_resolve(args):
    patterns = load_patterns()
    image = Image(args.exe)
    resolver = Resolver(image, patterns)
    resolver.resolve_all()
    report = build_report(image, resolver)
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("exe: %s" % image.exe)
    print("sha256: %s" % image.sha256)
    print("client: %s" % ("os" if image.is_oversea else "cn"))
    print()
    print("%-38s %-12s %s" % ("field", "value", "pattern hits"))
    for field, value in report["offsets"].items():
        shown = value if value is not None else "NONE"
        print("%-38s %-12s" % (field, shown))
    print()
    print("aux:")
    for field, value in report["aux"].items():
        print("%-38s %-12s" % (field, value if value is not None else "NONE"))
    print()
    print("pattern hit counts:")
    for name, stats in report["patternHits"].items():
        marker = "" if stats["count"] == 1 else "  <-- not unique"
        print("  %-56s %3d  %s%s" % (name, stats["count"], stats["first"] or "NONE", marker))
    return 0


def cmd_verify(args):
    patterns = load_patterns()
    image = Image(args.exe)
    resolver = Resolver(image, patterns)
    resolver.resolve_all()
    report = build_report(image, resolver)
    baseline = json.loads(pathlib.Path(args.baseline).read_text(encoding="utf-8"))
    failures = []
    expected_exe = baseline.get("exe", {})
    if expected_exe.get("sha256") and expected_exe["sha256"].lower() != image.sha256.lower():
        failures.append("executable sha256 mismatch: expected %s, got %s" % (expected_exe["sha256"], image.sha256))
    expected_offsets = baseline.get("offsets", {})
    for field, expected in sorted(expected_offsets.items()):
        actual = report["offsets"].get(field)
        if expected is None:
            if actual is not None:
                failures.append("offset unexpectedly resolved: %s = %s" % (field, actual))
            continue
        if actual is None or int(actual, 16) != int(expected, 16):
            failures.append("offset mismatch: %s expected %s got %s" % (field, expected, actual))
    expected_aux = baseline.get("aux", {})
    for field, expected in sorted(expected_aux.items()):
        actual = report["aux"].get(field)
        if actual != expected:
            failures.append("aux mismatch: %s expected %s got %s" % (field, expected, actual))
    expected_hits = baseline.get("patternHits", {})
    for name, stats in sorted(expected_hits.items()):
        actual = report["patternHits"].get(name)
        if actual is None:
            failures.append("pattern not scanned: %s" % name)
        elif actual["count"] != stats["count"]:
            failures.append("pattern hit count changed: %s expected %d got %d" % (name, stats["count"], actual["count"]))
        elif stats["count"] != 1:
            failures.append("pattern not unique: %s (%d hits)" % (name, stats["count"]))
    if failures:
        for failure in failures:
            print("FAIL " + failure)
        return 1
    print("OK %d offsets, %d aux values and %d pattern counts match baseline; exe sha256 matches." % (len(expected_offsets), len(expected_aux), len(expected_hits)))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subparsers = parser.add_subparsers(dest="command", required=True)
    resolve_parser = subparsers.add_parser("resolve", help="resolve all pattern offsets from a game executable")
    resolve_parser.add_argument("exe")
    resolve_parser.add_argument("--client", choices=["cn", "os"], default=None, help="informational; client is inferred from the file name")
    resolve_parser.add_argument("--json", default=None, help="write the full report to this file")
    resolve_parser.set_defaults(func=cmd_resolve)
    verify_parser = subparsers.add_parser("verify", help="verify a game executable against a baseline report")
    verify_parser.add_argument("exe")
    verify_parser.add_argument("--baseline", required=True)
    verify_parser.set_defaults(func=cmd_verify)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())