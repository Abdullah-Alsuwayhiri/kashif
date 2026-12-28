"""Run the official DeTT&CT 2.2.0 CLI UNCHANGED, with ATT&CK loaded once (speed).

    python dettect_fast.py <dettect_home> <cache_dir> <dettect.py arguments...>

Why: with --local-stix-path, DeTT&CT's generic.load_attack_data() builds a new ATT&CK client from the three STIX
bundles on EVERY call (its pickle cache is only used for online ATT&CK). `g` calls it many times, so one
`g` took ~75 s. This launcher imports DeTT&CT's own modules, wraps generic.load_attack_data with the same kind of
cache DeTT&CT uses online (the loaded data is pickled; every call gets a fresh unpickled copy, exactly as from
DeTT&CT's cache/ folder), and then runs dettect.py as __main__ with the given arguments. No DeTT&CT file is changed;
the output files are the same (tests/test_speed.py compares them with plain `python dettect.py`). An input file is parsed once per
command in the same way (read_yaml_once).

DeTT&CT changes a list of its own while it loads the techniques: generic._convert_stix_techniques_to_dict takes "Network Traffic
Content" out of generic.DETTECT_DATA_SOURCES. So only the first load in a process is right; a second one also loses that data
component, for 41 techniques. DeTT&CT itself loads once per command; the warm-up loads everything in one process. The list is
therefore put back after every load, so that each load is a first one (tests/test_visibility_same.py compares every technique).

Cache key: LOADER + data type + the local STIX path + size and modification time of the three STIX bundles (CORE is
read-only and checksummed in manifest.yaml).
"""

import copy
import hashlib
import os
import pickle
import runpy
import stat
import sys
import tempfile

# The version of what is kept in the cache. 2: the list DeTT&CT changes is put back (what 1 kept could lose a data component).
# Kashif reads nothing that an older version loaded, and calculates again what was made from it (runs.py, wizard.made_before).
LOADER = 2


def ours(path: str) -> bool:
    """True when this user made it and nobody else can write to it. Reading a pickle can run code, so no other one is read."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return st.st_uid == os.getuid() and not st.st_mode & 0o022 and not stat.S_ISLNK(st.st_mode)


def read_yaml_once() -> None:
    """DeTT&CT reads the same input file up to four times in one command (its type, its version, its health, its content), and reading is
    nearly all of the command's time. A file with the same content is parsed once; every reader gets a copy of its own."""
    from ruamel.yaml import YAML

    parse, kept = YAML.load, {}

    def load(self: YAML, stream: object) -> object:
        if not (hasattr(stream, 'read') and hasattr(stream, 'seek')):
            return parse(self, stream)
        text = stream.read()
        stream.seek(0)
        key = (text, tuple(self.typ), self.preserve_quotes, self.allow_duplicate_keys, str(self.version))
        if key in kept:
            stream.seek(0, 2)
            return pickle.loads(kept[key])  # made by this process, in memory only
        found = parse(self, stream)  # a file that cannot be read raises here, as always
        kept[key] = pickle.dumps(found)
        return found

    YAML.load = load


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

    def load(data_type: str) -> object:
        """One load as if it were the first of the process."""
        was = copy.deepcopy(generic.DETTECT_DATA_SOURCES)
        try:
            return original(data_type)
        finally:
            generic.DETTECT_DATA_SOURCES[:] = was

    def load_attack_data(data_type: str) -> object:
        path = generic.local_stix_path
        if path is None:  # online mode: DeTT&CT's own behaviour
            return original(data_type)
        key = hashlib.sha256(f'{LOADER}|{data_type}|{fingerprint(path)}'.encode()).hexdigest()[:32]
        blob = memory.get(key)
        if blob is None:
            f = os.path.join(cache_dir, key + '.pickle')
            os.makedirs(cache_dir, mode=0o700, exist_ok=True)
            if ours(cache_dir) and ours(f):
                with open(f, 'rb') as fh:
                    blob = fh.read()
            else:
                blob = pickle.dumps(load(data_type))
                fd, tmp = tempfile.mkstemp(dir=cache_dir, suffix='.tmp')
                with os.fdopen(fd, 'wb') as fh:
                    fh.write(blob)
                os.replace(tmp, f)  # parallel runs: last writer wins; every load gives the same content
            memory[key] = blob
        return pickle.loads(blob)  # a fresh copy per call, like DeTT&CT's cache

    generic.load_attack_data = load_attack_data
    read_yaml_once()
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
