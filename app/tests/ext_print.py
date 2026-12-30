"""Turns the answer of a plugin into plain text. The numbers are looked up in the data, as the page does it."""


def printed(answer, data):
    pair = next(iter(data['scores']['pairs']), {'techniques': []})
    tech, att = {t['id']: t for t in pair['techniques']}, {t['id']: t for t in data['reference.attack']['techniques']}
    ways = {t['id']: t for x in data['ways']['sets'] for t in x['techniques']}
    sigma = [t for x in data['reference.sigma']['sources'] for r in x['rules'] for t in r['techniques']]
    quality = {
        (e['log'], e['group']): '/'.join(str(q['score']) for q in e['quality'].values())
        for x in data['log_sources']['sets']
        for e in x['logs']
    }

    def each(tid, one):
        got = [(g['group'], one(g)) for g in tech[tid]['groups']]
        return got[0][1] if len({x for _, x in got}) == 1 else ', '.join(f'{g} {x}' for g, x in got)

    fill = {
        'technique': lambda x: f'{x} {att[x]["name"]}',
        'attack_groups': lambda x: f'{att[x]["groups"]} groups',
        'visibility': lambda x: each(x, lambda g: str(g['visibility']['score'])),
        'detection': lambda x: each(x, lambda g: str(g['detection'].get('score', 'no detection score saved'))),
        'rule_score': lambda x: each(x, lambda g: str((g['from_rules'] or {}).get('score', 'no rule'))),
        'ways': lambda x: f'{ways[x]["covered"]} of {ways[x]["counted"]} ways' if x in ways else 'not answered',
        'sigma_count': lambda x: f'{sigma.count(x)} published',
        'quality': lambda x: ', '.join(quality[y['log'], y['group']] for y in (x if isinstance(x, list) else [x])),
        'text': lambda x: f'{x["text"]}. {x["more"]}' if isinstance(x, dict) else x,
        'log_source': lambda x: x['log'],
        'tag': lambda x: '; '.join(f'[{words}]' for _, words in x) or '-',
    }
    sizes = {b['id']: len(b['rows']) for x in answer['sections'] for b in x['blocks'] if b['type'] == 'table'}
    out = [f'# {answer["title"]}']
    for part in answer['sections']:
        out.append(f'\n## {part["title"]}')
        for b in part['blocks']:
            if b['type'] == 'figure':
                n = b['value'] if 'value' in b else sizes[b['count_rows_of']]
                out.append(f'{n} {b["label"]}' + (f' ({b["source"]})' if b.get('source') else ''))
            elif b['type'] == 'list':
                out += [f'- {x}' for x in b['items']]
            elif b['type'] == 'table':
                out.append(f'[{b["id"]}, {b["show"]}] ' + ' | '.join(c['title'] for c in b['columns']))
                for r in b['rows']:
                    out.append(
                        '  '
                        + ' | '.join(
                            str(fill.get(c['kind'], str)(r[c['key']])) if c['key'] in r else '' for c in b['columns']
                        )
                    )
            else:
                out.append(('! ' if b['type'] == 'note' else '') + b['text'])
    return '\n'.join(out) + '\n'
