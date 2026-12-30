"""Paths and settings, from environment variables."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Folders and ports the app works with."""

    data: str  # writable data folder (datasources/, groups/, reports/ ...), under git
    core: str  # read-only CORE folder with manifest.yaml
    dettect_home: str  # official DeTT&CT v2.2.0 checkout (read-only)
    editor_port: str
    navigator_port: str
    plugin_dir: str = ''  # plugins somebody else wrote; '' = no such folder

    @property
    def datasources(self) -> str:
        """Folder of the data-source files."""
        return os.path.join(self.data, 'datasources')

    @property
    def pending(self) -> str:
        """Folder of pending (not yet saved) changes."""
        return os.path.join(self.data, '.pending')

    @property
    def attack_cache(self) -> str:
        """ATT&CK data loaded once by dettect_fast.py. These are pickles, and reading a pickle can run code: they are kept with the
        user Kashif runs as, never in the data folder, which can come from somebody else."""
        cache = os.environ.get('XDG_CACHE_HOME') or os.path.join(os.path.expanduser('~'), '.cache')
        return os.environ.get('KASHIF_ATTACK_CACHE') or os.path.join(cache, 'kashif', 'attack')

    @property
    def output_cache(self) -> str:
        """DeTT&CT outputs by input checksum (re-creatable; not versioned)."""
        return os.path.join(self.data, 'cache', 'outputs')

    @property
    def plugin_dirs(self) -> dict[str, str]:
        """Where plugins are looked for: the ones that come with Kashif, and the folder the administrator fills."""
        return {'builtin': os.path.join(os.path.dirname(__file__), 'plugins_builtin'), 'external': self.plugin_dir}

    @property
    def plugin_results(self) -> str:
        """The kept answers of plugins (services/ext/results.py); like runs/ not part of the history."""
        return os.path.join(self.data, 'plugin-results')

    @property
    def stix_path(self) -> str:
        """Folder of the ATT&CK 18.1 STIX bundles in CORE."""
        return os.path.join(self.core, 'attack', 'stix-18.1')


def load_settings() -> Settings:
    """Build the settings from environment variables."""
    data = os.environ.get('KASHIF_DATA', '/data')
    return Settings(
        data=data,
        core=os.environ.get('KASHIF_CORE', os.path.join(data, 'core')),
        dettect_home=os.environ.get('DETTECT_HOME', '/opt/DeTTECT'),
        editor_port=os.environ.get('DETTECT_EDITOR_PORT', '8080'),
        navigator_port=os.environ.get('NAVIGATOR_PORT', '4200'),
        plugin_dir=os.environ.get('KASHIF_PLUGIN_DIR', '/srv/plugins'),
    )
