"""Run the official DeTT&CT 2.0.0 CLI UNCHANGED, with ATT&CK loaded once (speed).

    python dettect_fast.py <dettect_home> <cache_dir> <dettect.py arguments...>

Why: with --local-stix-path, DeTT&CT's generic.load_attack_data() builds a new ATT&CK client from the three STIX
bundles on EVERY call (its pickle cache is only used for online ATT&CK). `g` calls it many times, so one
`g` took ~75 s. This launcher imports DeTT&CT's own modules, wraps generic.load_attack_data with the same kind of
cache DeTT&CT uses online (the loaded data is pickled; every call gets a fresh unpickled copy, exactly as from
DeTT&CT's cache/ folder), and then runs dettect.py as __main__ with the given arguments. No DeTT&CT file is changed;
the output files are the same (tests/test_speed.py compares them with plain `python dettect.py`).

Cache key: data type + the local STIX path + size and modification time of the three STIX bundles (CORE is
read-only and checksummed in manifest.yaml).
"""

import hashlib
import os
import pickle
import runpy
import sys
import tempfile


def main() -> None:
    """Run dettect.py with cached ATT&CK data (or only fill the cache with --kashif-warm)."""
    home, cache_dir = sys.argv[1], sys.argv[2]
    args = sys.argv[3:]
    sys.path.insert(0, home)
    import generic  # DeTT&CT's module, imported before any module copies it

    original = generic.load_attack_data
    memory = {}

    def fingerprint(path: str) -> str:
        parts = [os.path.abspath(path)]
        for d in ('enterprise-attack', 'ics-attack', 'mobile-attack'):
            f = os.path.join(path, d, f'{d}.json')
            st = os.stat(f) if os.path.exists(f) else None
            parts.append(f'{d}:{st.st_size}:{int(st.st_mtime)}' if st else f'{d}:-')
        return '|'.join(parts)

    def load_attack_data(data_type: str) -> object:
        path = generic.local_stix_path
        if path is None:  # online mode: DeTT&CT's own behaviour
            return original(data_type)
        key = hashlib.sha256(f'{data_type}|{fingerprint(path)}'.encode()).hexdigest()[:32]
        blob = memory.get(key)
        if blob is None:
            f = os.path.join(cache_dir, key + '.pickle')
            if os.path.exists(f):
                with open(f, 'rb') as fh:
                    blob = fh.read()
            else:
                blob = pickle.dumps(original(data_type))
                os.makedirs(cache_dir, exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=cache_dir, suffix='.tmp')
                with os.fdopen(fd, 'wb') as fh:
                    fh.write(blob)
                os.replace(tmp, f)  # parallel runs: last writer wins, same content
            memory[key] = blob
        return pickle.loads(blob)  # a fresh copy per call, like DeTT&CT's cache

    generic.load_attack_data = load_attack_data
    if args[:1] == ['--kashif-warm']:  # fill the cache once (app start): every ATT&CK data type
        import constants

        generic.local_stix_path = args[1]
        for name in sorted(n for n in dir(constants) if n.startswith('DATA_TYPE_')):
            try:
                load_attack_data(getattr(constants, name))
            except Exception as e:  # a type DeTT&CT cannot load locally is simply not cached
                print(f'[warm] {name}: {e}')
        return
    sys.argv = [os.path.join(home, 'dettect.py')] + args
    runpy.run_path(os.path.join(home, 'dettect.py'), run_name='__main__')


if __name__ == '__main__':
    main()
