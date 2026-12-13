#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Dyber, Inc.
#
# Generate tests/unit/pq-kat-vectors.h, the known-answer vectors used by
# tests/unit/test-cryptodev-pq.c and tests/qtest/virtio-crypto-pq-test.c,
# from NIST's ACVP server test files.
#
# The vectors are copied unchanged from the "internalProjection.json"
# files in https://github.com/usnistgov/ACVP-Server, directory
# gen-val/json-files/<ALGORITHM>/.  Which test cases are used is fixed
# below by tcId (or, where marked, the case with the shortest message in
# a test group, to keep the header small), so regenerating from the same
# ACVP commit gives the same header.
#
# Usage: gen-pq-kat.py ACVP_JSON_FILES_DIR ACVP_COMMIT > pq-kat-vectors.h

import json
import os
import sys

ACVP_URL = "https://github.com/usnistgov/ACVP-Server"


def load(top, name):
    with open(os.path.join(top, name, "internalProjection.json")) as f:
        return json.load(f)


def group(doc, **match):
    for g in doc["testGroups"]:
        if all(g.get(k) == v for k, v in match.items()):
            return g
    raise KeyError(match)


def case(g, tc_id):
    for t in g["tests"]:
        if t["tcId"] == tc_id:
            return t
    raise KeyError(tc_id)


def shortest(g):
    return min(g["tests"], key=lambda t: (len(t["message"]), t["tcId"]))


def c_str(name, value, out):
    """Emit a hex string field, 64 hex digits per line."""
    if value == "":
        out.append('        .%s = "",' % name)
        return
    out.append("        .%s =" % name)
    for i in range(0, len(value), 64):
        sep = "," if i + 64 >= len(value) else ""
        out.append('            "%s"%s' % (value[i:i + 64].lower(), sep))


def emit(out, ctype, var, rows):
    out.append("static const %s %s[] = {" % (ctype, var))
    for fields in rows:
        out.append("    {")
        for name, value in fields:
            if isinstance(value, bool):
                out.append("        .%s = %s," % (name, "true" if value
                                                    else "false"))
            elif isinstance(value, int):
                out.append("        .%s = %d," % (name, value))
            elif name in ("name", "source"):
                out.append('        .%s = "%s",' % (name, value))
            else:
                c_str(name, value, out)
        out.append("    },")
    out.append("};")
    out.append("")


def src(algo_dir, tg, tc):
    return "%s tgId %d tcId %d" % (algo_dir, tg["tgId"], tc["tcId"])


def main():
    top, commit = sys.argv[1], sys.argv[2]

    kem_keygen = load(top, "ML-KEM-keyGen-FIPS203")
    kem_ed = load(top, "ML-KEM-encapDecap-FIPS203")
    dsa_keygen = load(top, "ML-DSA-keyGen-FIPS204")
    dsa_siggen = load(top, "ML-DSA-sigGen-FIPS204")
    dsa_sigver = load(top, "ML-DSA-sigVer-FIPS204")
    slh_keygen = load(top, "SLH-DSA-keyGen-FIPS205")
    slh_siggen = load(top, "SLH-DSA-sigGen-FIPS205")
    slh_sigver = load(top, "SLH-DSA-sigVer-FIPS205")

    keygen, encaps, decaps, keycheck = [], [], [], []
    for ps, kg_tc, enc_tc, dec_tcs in (("ML-KEM-768", 26, 26, (86, 87)),
                                       ("ML-KEM-1024", 51, 51, (96,))):
        d = "ML-KEM-keyGen-FIPS203"
        g = group(kem_keygen, parameterSet=ps)
        t = case(g, kg_tc)
        keygen.append([("name", ps), ("source", src(d, g, t)),
                       ("seed", t["d"] + t["z"]), ("pk", t["ek"]),
                       ("sk", t["dk"])])
        d = "ML-KEM-encapDecap-FIPS203"
        g = group(kem_ed, parameterSet=ps, function="encapsulation")
        t = case(g, enc_tc)
        encaps.append([("name", ps), ("source", src(d, g, t)),
                       ("pk", t["ek"]), ("m", t["m"]), ("ct", t["c"]),
                       ("ss", t["k"])])
        g = group(kem_ed, parameterSet=ps, function="decapsulation")
        for tc in dec_tcs:
            t = case(g, tc)
            decaps.append([("name", ps), ("source", src(d, g, t)),
                           ("valid_ct", t["testPassed"]), ("sk", t["dk"]),
                           ("ct", t["c"]), ("ss", t["k"])])
    d = "ML-KEM-encapDecap-FIPS203"
    for fn, tc, key in (("encapsulationKeyCheck", 136, "ek"),
                        ("decapsulationKeyCheck", 126, "dk")):
        g = group(kem_ed, parameterSet="ML-KEM-768", function=fn)
        t = case(g, tc)
        assert not t["testPassed"]
        keycheck.append([("name", "ML-KEM-768"), ("source", src(d, g, t)),
                         ("is_public", key == "ek"), ("key", t[key])])

    d = "ML-DSA-keyGen-FIPS204"
    g = group(dsa_keygen, parameterSet="ML-DSA-65")
    t = case(g, 26)
    keygen.append([("name", "ML-DSA-65"), ("source", src(d, g, t)),
                   ("seed", t["seed"]), ("pk", t["pk"]), ("sk", t["sk"])])
    d = "SLH-DSA-keyGen-FIPS205"
    g = group(slh_keygen, parameterSet="SLH-DSA-SHAKE-128s")
    t = case(g, 11)
    keygen.append([("name", "SLH-DSA-SHAKE-128s"), ("source", src(d, g, t)),
                   ("seed", t["skSeed"] + t["skPrf"] + t["pkSeed"]),
                   ("pk", t["pk"]), ("sk", t["sk"])])

    sign, verify = [], []
    for ps, doc, d, rnd_key in (
            ("ML-DSA-65", dsa_siggen, "ML-DSA-sigGen-FIPS204", "rnd"),
            ("SLH-DSA-SHAKE-128s", slh_siggen, "SLH-DSA-sigGen-FIPS205",
             "additionalRandomness")):
        for det in (True, False):
            g = group(doc, parameterSet=ps, deterministic=det,
                      signatureInterface="external", preHash="pure")
            t = shortest(g)
            sign.append([("name", ps), ("source", src(d, g, t)),
                         ("deterministic", det), ("sk", t["sk"]),
                         ("ctx", t["context"]), ("msg", t["message"]),
                         ("rnd", "" if det else t[rnd_key]),
                         ("sig", t["signature"])])
    for ps, doc, d, tcs in (
            ("ML-DSA-65", dsa_sigver, "ML-DSA-sigVer-FIPS204", (32, 33, 40)),
            ("SLH-DSA-SHAKE-128s", slh_sigver, "SLH-DSA-sigVer-FIPS205",
             (337, 343, 347))):
        g = group(doc, parameterSet=ps, signatureInterface="external",
                  preHash="pure")
        for tc in tcs:
            t = case(g, tc)
            verify.append([("name", ps),
                           ("source", src(d, g, t) + ": " + t["reason"]),
                           ("valid", t["testPassed"]), ("pk", t["pk"]),
                           ("ctx", t["context"]), ("msg", t["message"]),
                           ("sig", t["signature"])])

    out = [
        "/*",
        " * Known-answer vectors for the post-quantum virtio-crypto tests.",
        " *",
        " * GENERATED by scripts/quantavirt/gen-pq-kat.py; do not edit.",
        " * Source: NIST ACVP server test files, %s" % ACVP_URL,
        " * commit %s," % commit,
        " * gen-val/json-files/<algorithm>/internalProjection.json.",
        " * Each entry's .source names the file, test group and test case.",
        " * All values are hex strings, as in the ACVP files.",
        " *",
        " * SPDX-License-Identifier: GPL-2.0-or-later",
        " * (the vectors themselves are NIST data, not subject to copyright)",
        " */",
        "",
        "#ifndef PQ_KAT_VECTORS_H",
        "#define PQ_KAT_VECTORS_H",
        "",
        "typedef struct PQKatKeyGen {",
        "    const char *name, *source;",
        "    const char *seed, *pk, *sk;",
        "} PQKatKeyGen;",
        "",
        "typedef struct PQKatEncaps {",
        "    const char *name, *source;",
        "    const char *pk, *m, *ct, *ss;",
        "} PQKatEncaps;",
        "",
        "typedef struct PQKatDecaps {",
        "    const char *name, *source;",
        "    bool valid_ct;",
        "    const char *sk, *ct, *ss;",
        "} PQKatDecaps;",
        "",
        "/* FIPS 203 section 7 input checks: keys that must be refused */",
        "typedef struct PQKatKeyCheck {",
        "    const char *name, *source;",
        "    bool is_public;",
        "    const char *key;",
        "} PQKatKeyCheck;",
        "",
        "typedef struct PQKatSign {",
        "    const char *name, *source;",
        "    bool deterministic;",
        "    const char *sk, *ctx, *msg, *rnd, *sig;",
        "} PQKatSign;",
        "",
        "typedef struct PQKatVerify {",
        "    const char *name, *source;",
        "    bool valid;",
        "    const char *pk, *ctx, *msg, *sig;",
        "} PQKatVerify;",
        "",
    ]
    emit(out, "PQKatKeyGen", "pq_kat_keygen", keygen)
    emit(out, "PQKatEncaps", "pq_kat_encaps", encaps)
    emit(out, "PQKatDecaps", "pq_kat_decaps", decaps)
    emit(out, "PQKatKeyCheck", "pq_kat_keycheck", keycheck)
    emit(out, "PQKatSign", "pq_kat_sign", sign)
    emit(out, "PQKatVerify", "pq_kat_verify", verify)
    out.append("#endif /* PQ_KAT_VECTORS_H */")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
