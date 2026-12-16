#!/usr/bin/env python3
"""
skill_inventory.py  -  SEC-100 Module 34 lab starter (standard library only)

Goal: finish the two TODO functions so this script runs and prints a MARKER.

This is a build-skills exercise: you are completing code someone else started,
reading it to understand what it does, and making it run. Everything you need
is already in this file. Do NOT change SKILL_AREAS or the marker() formula -
only implement the two functions marked TODO.

Run it with:   python3 skill_inventory.py
Grade it with: python3 /path/to/lab/check.py /path/to/your/notebook
"""

import hashlib

# A sampling of the SEC-100 skill areas and representative modules in each.
# (Do not edit this data - the grader relies on it.)
SKILL_AREAS = {
    "general":   ["linux", "windows", "python", "networking", "cryptography"],
    "offensive": ["pentest-process", "enumeration", "web-attacks", "cloud-offense"],
    "defensive": ["soc", "incident-response", "vuln-mgmt", "malware-analysis"],
    "build":     ["secure-dev", "input-validation", "cloud-arch", "assurance"],
    "personal":  ["careers", "learning-plan"],
}


def area_count():
    """Return the number of skill AREAS defined in SKILL_AREAS.

    TODO: replace the line below so it returns how many top-level areas
    SKILL_AREAS has (hint: len() of the dictionary).
    """
    raise NotImplementedError("TODO: return the number of skill areas")


def module_count():
    """Return the TOTAL number of sampled modules across all areas.

    TODO: replace the line below so it returns the total count of module
    names across every area (hint: sum the len() of each list of modules).
    """
    raise NotImplementedError("TODO: return the total number of sampled modules")


def marker():
    """Derive a deterministic marker from the counts above.

    This is already written for you. Once area_count() and module_count()
    return the right numbers, the marker becomes a fixed value the grader
    can verify. Do not change this formula.
    """
    seed = f"sec100-build-skills-{area_count()}-{module_count()}".encode("utf-8")
    digest = hashlib.sha256(seed).hexdigest()[:8].upper()
    return f"BUILD-SKILLS-{digest}"


def main():
    print(f"Skill areas: {area_count()}")
    print(f"Total sampled modules: {module_count()}")
    print(f"MARKER: {marker()}")


if __name__ == "__main__":
    main()
