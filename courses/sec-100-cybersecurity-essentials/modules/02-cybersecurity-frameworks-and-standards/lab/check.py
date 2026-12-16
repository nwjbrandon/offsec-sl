#!/usr/bin/env python3
"""Offline answer-checker for the SEC-100 Module 02 frameworks lab.

Usage:
    python3 check.py answers.txt

It reads your answers file (KEY=VALUE lines) and tells you, per exercise, which
items are correct. Expected answers are stored only as salted SHA-256 hashes, so
this file is NOT an answer key -- it can confirm a correct answer but will not
reveal one. Standard library only; no network, no third-party packages.

Run it with isolation if you like:   python3 -I check.py answers.txt
"""
import sys
import re
import hashlib

SALT = "sec100-m02-frameworks"

# key -> list of accepted salted-SHA256 digests of the normalized answer
EXPECTED = {
    "1a": ["113f58ef6898c4cbdea7555e8f39a9a30d88648bbb09080aef61f2e1d5e6f532"],
    "1b": ["e82e891bf47c751f288b0b812b5b7ec9ab56650b36761f8c7c67187c15acd9c7"],
    "1c": ["12cce1fefe0e50f75ee884fcb9389c7b24e7b222fd3ed3cfec2f626a1751bd75"],
    "1d": ["72e05aaa11acb2b0791a39a30a698825b27e5508df0117d18f718acbf4c05a04"],
    "1e": ["113f58ef6898c4cbdea7555e8f39a9a30d88648bbb09080aef61f2e1d5e6f532"],
    "1f": ["72e05aaa11acb2b0791a39a30a698825b27e5508df0117d18f718acbf4c05a04"],
    "1g": ["12cce1fefe0e50f75ee884fcb9389c7b24e7b222fd3ed3cfec2f626a1751bd75"],
    "1h": ["113f58ef6898c4cbdea7555e8f39a9a30d88648bbb09080aef61f2e1d5e6f532"],
    "2.G1": ["08567a446dd414da87ebef5fcb732b8eb1d4c48a84344a59f224457ef3b97c25"],
    "2.G2": ["77bce383194b3f00bdadcdef9fe9b3b20ba1a097178934ba2eddff50ccbe8159"],
    "2.G3": ["8d0b11eac55fec623133726a1d4033b07865696ee468ab17551c80b45de1eee2"],
    "2.G4": ["f71a84be419826d967d6823a60cbf14e34c478b85e352e0a3bcaa7a367c3286b"],
    "2.G5": ["da931940812137d8a668868ba4cc94a8d4cc5439251c7c9322b0de2608cd1b59"],
    "2.G6": ["c3bf8bd40db4745c03ab5a2e0c747bb3e757b958a9e66c94436d64f37ddf337c"],
    "2.G7": ["77bce383194b3f00bdadcdef9fe9b3b20ba1a097178934ba2eddff50ccbe8159"],
    "2.G8": ["77bce383194b3f00bdadcdef9fe9b3b20ba1a097178934ba2eddff50ccbe8159"],
    "3.G1": ["dbdb16b5e4ce2889fb0a02ea5ce69d11a450cf54f0a46bae63c14cdf2a2c4c60"],
    "3.G2": ["22c57fbde28cfbd9b76d30dc515b8d558eb11815fcca483b07836a2e9266e1d5"],
    "3.G3": ["5a0393107d504b3cfd0087181d9c7ef9188faaecf4d3226ea54a95ec32657d88"],
    "3.G4": ["d96162c546b085e826d817bee8383ecd6add6765c4890ce964eed7b7d2f6d07f"],
    "3.G5": ["32b91a9f7463b1cff821e152a4c66661c68121a95a1ed73903e34a56e0bcfe74"],
    "3.G6": ["74c247a775f45e429582218a7a810255764b6f8b090617485caf0dbd4903b38a",
             "df9076546fa4e4593ecdb6ae9d35285fe9be0c6cb9f5c77847c3dd1e1fba7714"],
    "3.G7": ["5b8a5d683dd61b7e098e19241157f182f530a8b7e92bfb7f8c4e1d7f0e12c9a4"],
    "3.G8": ["6dabd415d61c6be21040ca616cf664951b12050ac5bbe9426076fa7243153c16"],
    "4.S1": ["a13655cdb568e18e1a2a04c6320afca46c793feded5d04f397368a06ee6eb6ad"],
    "4.S2": ["2e4ea495a3f26d62f97be58c907314b90066da6eaefba8a42452920ef46df55d"],
    "4.S3": ["6b65ed220783b7cd35c6ddd5afb5c384a7325019fd5ffbbc665267092e10410b",
             "e997c04314b0a6e3f3a6bc64961c6c12a597d14751985de38a9b75cc246c77da"],
    "4.S4": ["75a9ccac21a5a75f7ba4824461b45f64b5827cd07a419cc667c410dc8f7d45b3",
             "0e6b3d5ab0eb5da46ea1f4c626cfb79885cb66bd666643bd77d020acfc80b49b",
             "535916f85571701f170f78d81202501bb4a4764c393a3e7ba459088fe6c80da8"],
    "4.S5": ["7e5c4f7667717fb06602594943918086cdf8589930ddb9f9ae95780b696e3d08",
             "f2b2eac730330b1c1d20b07a32734c989f1001bf7c89f5d4222f2172652f0bff"],
    "4.S6": ["9234ab134904c0f7b96a894d6d2fcc1d008ec777ceaa5727458640e1446e4a35",
             "8c87f240a6fbf7d62b3bdd7b89a760160cc6788055f8a820d78b4147b62751c1",
             "8b5e0d9030d678c0a18cc7de6297652e1e68e483fa5c532f2906b54de9f386a0"],
    "5.Sc1": ["5d621e7f9893ec1548b4651400317355ca5e56924ea5d16c6f162d5c48fc70b4"],
    "5.Sc2": ["fee73c9d0ddfd877dfcbe828367b72eccb6646531415493c47b4a7cf22e35615"],
    "5.Sc3": ["113f58ef6898c4cbdea7555e8f39a9a30d88648bbb09080aef61f2e1d5e6f532"],
    "6a": ["32141c58b3ef07169b014c933240685139e18d8c9747e281ab74faad1a5954ec",
           "628dfb751981904f1a340de4e64fa5d021378d1456cf1cc84ad63e464b75f32d",
           "dbdb16b5e4ce2889fb0a02ea5ce69d11a450cf54f0a46bae63c14cdf2a2c4c60"],
    "6b": ["9234ab134904c0f7b96a894d6d2fcc1d008ec777ceaa5727458640e1446e4a35",
           "8c87f240a6fbf7d62b3bdd7b89a760160cc6788055f8a820d78b4147b62751c1",
           "8b5e0d9030d678c0a18cc7de6297652e1e68e483fa5c532f2906b54de9f386a0"],
    "6c": ["bbf688612e72ee7e91f9f99a1f73ab8bb7fc90c7a5302f5e8439704638107820",
           "dbdb16b5e4ce2889fb0a02ea5ce69d11a450cf54f0a46bae63c14cdf2a2c4c60"],
}

EXERCISES = [
    ("Exercise 1 - Framework / standard / control / regulation",
     ["1a", "1b", "1c", "1d", "1e", "1f", "1g", "1h"]),
    ("Exercise 2 - NIST CSF function per gap",
     ["2.G1", "2.G2", "2.G3", "2.G4", "2.G5", "2.G6", "2.G7", "2.G8"]),
    ("Exercise 3 - CIS Control per gap",
     ["3.G1", "3.G2", "3.G3", "3.G4", "3.G5", "3.G6", "3.G7", "3.G8"]),
    ("Exercise 4 - Which framework / standard / regulation applies",
     ["4.S1", "4.S2", "4.S3", "4.S4", "4.S5", "4.S6"]),
    ("Exercise 5 - Compliance vs. security",
     ["5.Sc1", "5.Sc2", "5.Sc3"]),
    ("Exercise 6 - Capstone",
     ["6a", "6b", "6c"]),
]


def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


def digest(s):
    return hashlib.sha256((SALT + norm(s)).encode()).hexdigest()


def parse(path):
    answers = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line or "=" not in line:
                continue
            key, val = line.split("=", 1)
            answers[key.strip()] = val.strip()
    return answers


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 check.py answers.txt")
        return 2
    answers = parse(sys.argv[1])

    total = 0
    correct = 0
    for title, keys in EXERCISES:
        print("\n" + title)
        print("-" * len(title))
        ex_ok = 0
        for key in keys:
            total += 1
            given = answers.get(key, "")
            if given and digest(given) in EXPECTED[key]:
                print("  [PASS] {:<6} {}".format(key, given))
                correct += 1
                ex_ok += 1
            elif given:
                print("  [FAIL] {:<6} {}  (not correct - re-read the content)".format(key, given))
            else:
                print("  [    ] {:<6} (blank)".format(key))
        print("  => {}/{} correct".format(ex_ok, len(keys)))

    print("\n" + "=" * 40)
    print("TOTAL: {}/{} correct".format(correct, total))
    if correct == total:
        print("SUCCESS - all items mapped correctly. Lab complete.")
        return 0
    print("Keep going - fix the [FAIL] and blank items, then re-run.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
