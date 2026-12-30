"""A plugin is found by its folder and its manifest (services/ext/manifest.py, registry.py). Nothing of it runs for that. Invented plugins."""

import dataclasses
import json
import os

import pytest

from kashif.config import Settings, load_settings
from kashif.services.ext import data, manifest, registry

GOOD = {
    **{
        'id': 'toy',
        'name': 'Toy',
        'version': '1.0.0',
        'author': 'Nobody',
        'licence': 'none',
        'about': 'An invented plugin.',
    },
    'needs': {'interface': '1.0', 'data': '1.0', 'experimental': True},
    **{'kind': 'report', 'reads': ['rules'], 'proposes': [], 'takes': [], 'params': [], 'limits': {'seconds': 5}},
}
PICK = {'name': 'pick', 'type': 'choice', 'label': 'Pick', 'choices': [['a', 'A']], 'default': 'a'}


def plugin(root, at='toy', main='', text=None, **change):
    """A plugin folder. A change to None leaves the key out."""
    folder = root / at
    folder.mkdir(parents=True)
    doc = {k: v for k, v in (GOOD | {'id': at} | change).items() if v is not None}
    (folder / 'manifest.json').write_text(json.dumps(doc) if text is None else text)
    (folder / 'main.py').write_text(main)
    return folder


@pytest.fixture
def settings(data_dir, tmp_path, monkeypatch):
    """Two folders of the test: own/ for the plugins that come with Kashif, ext/ for the others."""
    (tmp_path / 'ext').mkdir()
    dirs = property(lambda s: {'builtin': str(tmp_path / 'own'), 'external': s.plugin_dir})
    monkeypatch.setattr(Settings, 'plugin_dirs', dirs)
    return dataclasses.replace(load_settings(), plugin_dir=str(tmp_path / 'ext'))


needs = lambda **x: {'needs': GOOD['needs'] | x}
FAULTS = {
    'no version': ({'version': None}, 'its manifest has no version.'),
    'a short version': ({'version': '1.0'}, 'three numbers'),
    'an unknown key': ({'colour': 'red'}, 'unknown key “colour”'),
    'an unknown part': ({'reads': ['secrets']}, '“secrets”, and there is no such part'),
    'a part twice': ({'reads': ['rules', 'rules']}, 'names a part twice'),
    'a wrong id': ({'id': 'Toy Plugin'}, 'lower-case letters'),
    'another id than its folder': ({'id': 'other'}, 'its folder has another name'),
    'not JSON': ({'text': '{"id": '}, 'is not valid JSON'),
    'a list': ({'text': '[]'}, 'one JSON object'),
    'very deep JSON': ({'text': '[' * 60_000}, 'is not valid JSON'),
    'too large': ({'text': json.dumps(GOOD | {'about': 'x' * 70_000})}, 'larger than 64 KB'),
    'no name': ({'name': ' '}, 'its name has to be a text'),
    'a name of two lines': ({'name': 'a\nb'}, 'one line'),
    'a wrong kind': ({'kind': 'theme'}, 'its kind has to be “report”'),
    'too many seconds': ({'limits': {'seconds': 301}}, 'from 1 to 300'),
    'another limit': ({'limits': {'memory': 5}}, 'may only have “seconds”'),
    'params that are no list': ({'params': {}}, 'has to be a list'),
    'an unknown type of parameter': (
        {'params': [{'name': 'x', 'type': 'file', 'label': 'x'}]},
        'environment, choice, number',
    ),
    'an unknown key in a parameter': ({'params': [PICK | {'hint': 'x'}]}, 'unknown key “hint”'),
    'two parameters with one name': ({'params': [PICK, PICK]}, 'a name of its own'),
    'a default that is no choice': ({'params': [PICK | {'default': 'b'}]}, 'default of “pick” does not fit'),
    'no version of the interface': (needs(interface=1), 'which version of “interface”'),
    # what comes later is refused with that sentence
    'something in proposes': ({'proposes': ['log_sources']}, f'“proposes”. {manifest.LATER}'),
    'something in takes': ({'takes': ['csv']}, f'“takes”. {manifest.LATER}'),
    'the kind import': ({'kind': 'import'}, f'“import”. {manifest.LATER}'),
    'the kind source': ({'kind': 'source'}, f'“source”. {manifest.LATER}'),
    **{f'the reserved part {x}': ({'reads': [x]}, f'“{x}”. {manifest.LATER}') for x in data.RESERVED},
    'not experimental': (needs(experimental=False), 'The interface can still change'),
    'a newer interface': (needs(interface='2.0'), 'it needs interface 2.0; this Kashif has 1.0'),
    'newer data': (needs(data='1.1'), 'it needs data 1.1; this Kashif has 1.0'),
}


@pytest.mark.parametrize('fault', FAULTS)
def test_a_broken_manifest_is_left_out_with_a_sentence(settings, tmp_path, fault):
    change, says = FAULTS[fault]
    plugin(tmp_path / 'ext', **change)
    plugin(tmp_path / 'ext', 'fine')
    found = registry.scan(settings, external=True)
    assert 'toy' not in found.plugins and 'fine' in found.plugins
    ((name, words),) = found.problems
    assert name == 'toy' and words.startswith('The plugin in folder “toy” was left out: ') and says in words, words
    assert words.endswith('.') and '\n' not in words


def test_nothing_in_a_plugin_runs_while_it_is_found(settings, tmp_path):
    marker = tmp_path / 'it-ran'
    main = f"open({str(marker)!r}, 'w').write('x')"
    folder = plugin(tmp_path / 'ext', main=main)
    (folder / '__init__.py').write_text(main)
    (folder / 'conftest.py').write_text(main)
    found = registry.scan(settings, external=True)
    assert 'toy' in found.plugins and not marker.exists()
    assert sorted(os.listdir(folder)) == ['__init__.py', 'conftest.py', 'main.py', 'manifest.json']


def test_plugins_of_others_are_only_looked_for_when_they_are_switched_on(settings, tmp_path):
    plugin(tmp_path / 'ext')
    assert 'toy' not in registry.scan(settings, external=False).plugins
    assert not registry.scan(dataclasses.replace(settings, plugin_dir='/nowhere'), external=True).problems


def test_two_plugins_with_one_id_are_both_left_out(settings, tmp_path):
    plugin(tmp_path / 'ext')
    plugin(tmp_path / 'own')
    found = registry.scan(settings, external=True)
    assert not found.plugins and len(found.problems) == 1 and 'Two plugins have the id “toy”' in found.problems[0][1]
    assert registry.scan(settings, external=False).plugins['toy'].builtin


def test_a_link_is_not_followed(settings, tmp_path):
    secret = tmp_path / 'secret'
    secret.mkdir()
    (secret / 'text').write_text('private')
    (plugin(tmp_path / 'ext', 'link-in-it') / 'notes').symlink_to(secret)
    (plugin(tmp_path / 'ext', 'file-in-it') / 'notes.txt').symlink_to(secret / 'text')
    (tmp_path / 'ext' / 'itself').symlink_to(plugin(tmp_path / 'elsewhere', 'itself'))
    linked = plugin(tmp_path / 'ext', 'manifest-elsewhere')
    (linked / 'manifest.json').rename(secret / 'm.json')
    (linked / 'manifest.json').symlink_to(secret / 'm.json')
    found = registry.scan(settings, external=True)
    assert not found.plugins and len(found.problems) == 4


def test_the_hash_changes_with_every_byte(settings, tmp_path):
    folder = plugin(tmp_path / 'ext', main='print(1)')
    (folder / 'notes').mkdir()
    (folder / 'notes' / 'a.txt').write_text('ab')
    first = registry.content_hash(str(folder))
    assert first == registry.scan(settings, external=True).plugins['toy'].hash
    seen = {first}
    for path, text in (('main.py', 'print(2)'), ('notes/a.txt', 'ac'), ('notes/b.txt', ''), ('notes/a.txt', 'a')):
        (folder / path).write_text(text)
        seen.add(registry.content_hash(str(folder)))
    (folder / 'notes' / 'b.txt').rename(folder / 'notes' / 'c.txt')
    seen.add(registry.content_hash(str(folder)))
    assert len(seen) == 6


def test_a_very_large_plugin_is_left_out(settings, tmp_path):
    folder = plugin(tmp_path / 'ext')
    with open(folder / 'big', 'wb') as f:
        f.truncate(registry.MAX_BYTES + 1)
    assert 'larger than 20 MB' in registry.scan(settings, external=True).problems[0][1]


def test_what_a_person_chose_is_checked():
    params = [
        PICK,
        {'name': 'n', 'type': 'number', 'label': 'How many', 'min': 1, 'max': 9, 'default': 3},
        {'name': 'f', 'type': 'flag', 'label': 'Long', 'default': False},
        {'name': 't', 'type': 'text', 'label': 'Words', 'default': ''},
        {'name': 'e', 'type': 'environment', 'label': 'Pair'},
    ]
    m = manifest.check(GOOD | {'params': params}, 'toy')
    assert m.environment == 'e' and manifest.defaults(m) == {'pick': 'a', 'n': 3, 'f': False, 't': ''}
    assert manifest.values(m, {'pick': 'a', 'n': '9', 'f': 'on', 't': ' x '}) == {
        'pick': 'a',
        'n': 9,
        'f': True,
        't': 'x',
    }
    assert manifest.values(m, {'pick': 'a', 'n': '1'})['f'] is False
    for bad, says in (
        ({'pick': 'z'}, 'choose one'),
        ({'n': '10'}, '1 to 9'),
        ({'n': 'x'}, '1 to 9'),
        ({'t': 'a\nb'}, 'one line'),
    ):
        with pytest.raises(manifest.Fault, match=says):
            manifest.values(m, {'pick': 'a', 'n': '1'} | bad)
