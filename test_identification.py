"""Офлайн-приёмка практической идентификации, без обращения к провайдеру."""
import contextlib
import copy
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dubias
import dubias_backends
import engine
import fusion
import probes
import report
import stinger
from test_backends import BANK, FakeDetector, document, native_result, series_rows
from test_report import hero, simple_part


RELAY = Path('reports/20261229-040022-711352/report.json')
CHECKPOINT = Path('reports/progress-20261229-034639-351268.json')


class BehaviorHoldout(unittest.TestCase):
    def test_paired_groups(self):
        documents = {k: json.loads((Path('validation') / file).read_bytes())
                     for k, file in fusion.DEFAULT_FILES.items()}
        validation = fusion.validate(documents['hellinger'], documents['native'], documents['hybrid'])
        inputs = [fusion._group_map(documents[k], k) for k in ('hellinger', 'native')]
        models = documents['native']['bank_models']
        groups = defaultdict(list)
        for row in validation['groups']:
            groups[row['source_label'], row['params']].append(row)
        counts = Counter()
        for rows in groups.values():
            self.assertEqual(len({r['truth'] for r in rows}), 1)
            truth = rows[0]['truth']
            name = 'known' if truth in models else 'unknown'
            rounds = [r['fusion'] for r in rows]
            match = fusion.behavioral_match(rounds, models)
            counts[name, 'total'] += 1
            if len(rows) >= 2 and all(r['samples'] == 3 for r in rows):
                counts[name, 'complete'] += 1
            else:
                self.assertIsNone(match)
            if match:
                counts[name, 'strong'] += 1
                self.assertEqual(match, truth)
            if name == 'unknown':
                self.assertIsNone(match)
                # Худший случай: неизвестный источник заявляет ID первого лидера Native.
                claim = rounds[0]['consensus']['native_decision']
                simulated = [fusion.assess(*(m[r['source_label'], r['group']] for m in inputs),
                                           claimed=claim, bank_models=models)
                             for r in rows]
                if fusion.behavioral_match(simulated, models):
                    counts[name, 'false_claim'] += 1
        self.assertEqual(len(validation['groups']), 188)
        self.assertEqual(counts, {('known', 'total'): 93, ('known', 'complete'): 88,
                                  ('known', 'strong'): 47, ('unknown', 'total'): 3,
                                  ('unknown', 'complete'): 3, ('unknown', 'false_claim'): 1})


def replay(*, probability=.99, h_decision=None, repeat=False, model='a', stopped=False,
           scope='reference-closed-set', incomplete=False, alias=False, count=2):
    detector = FakeDetector(native_result(probability=probability, scope=scope))
    backend = dubias_backends.select('hybrid', bank=BANK, detector=detector)
    rows = []
    for i in range(1, count + 1):
        group = series_rows(i)
        group[0]['sequence'][0] = 1 if repeat else i
        rows.extend(group)
    rows[0]['alias'] = alias
    if incomplete:
        rows.pop()
    doc = dict(document(rows), model=model, stop='stop' if stopped else None)
    h = {'ranking': [{'model': h_decision or 'b', 'distance': .04}, {'model': 'a', 'distance': .041}],
         'decision': h_decision, 'reason': 'Отрыв < 0.005', 'margin': .001,
         'minimum_margin': .005, 'distance_threshold': .07}
    with patch('dubias.rank', return_value=h):
        return engine.analyze(doc, backend=backend)


class IdentificationTests(unittest.TestCase):
    def test_offline_cli_synthetic_export(self):
        doc = document(series_rows(1) + series_rows(2))
        doc['results']['chat']['rows'][-1]['sequence'][0] = 11
        doc['results']['chat']['number_rank'] = {'decision': 'stale'}
        detector = FakeDetector(native_result(probability=.999))
        h = {'ranking': [{'model': 'b', 'distance': .1}, {'model': 'a', 'distance': .101}],
             'decision': None, 'reason': 'Малый отрыв'}
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            source = Path('сохранённый отчёт.json')
            original = json.dumps(doc).encode()
            source.write_bytes(original)
            out = io.StringIO()
            with patch('sys.argv', ['stinger', str(source), '--mode', 'offline', '--backend', 'hybrid',
                                    '--bank', 'fixture.json']), patch('dubias.load_bank', return_value=BANK), \
                    patch('dubias_backends.load_detector', return_value=detector), \
                    patch('dubias.rank', return_value=h) as rank, patch('stinger.request') as request, \
                    patch('stinger.run') as run, contextlib.redirect_stdout(out):
                stinger.main()
            request.assert_not_called()
            run.assert_not_called()
            self.assertEqual(len(detector.calls), 2)
            self.assertEqual(rank.call_count, 2)
            self.assertEqual(source.read_bytes(), original)
            dest = Path(out.getvalue().strip())
            data = json.loads((dest / 'report.json').read_bytes())['results']['chat']['number_rank']
            self.assertIsNone(data['decision'])
            self.assertEqual(data['fusion']['behavioral_status'], 'strong')
            self.assertIn(report.VERDICTS['strong'][0], hero((dest / 'report.html').read_text('utf8')))

    def test_hard_gates(self):
        vector = [{'model': 'a', 'distance': .125}, {'model': 'b', 'distance': .25}]
        with patch('dubias._rank_vector', return_value=vector):
            def rank(thresholds, margin):
                return dubias.rank([[1] * 80] * 3, {'thresholds': thresholds, 'margin': margin})
            self.assertEqual(rank({'a': .125}, .125)['decision'], 'a')
            self.assertIn('Нет калиброванного', rank({}, .125)['reason'])
            denied = rank({'a': .1}, .2)
            self.assertIsNone(denied['decision'])
            self.assertIn('Дистанция', denied['reason'])
            self.assertIn('Отрыв', denied['reason'])

    def test_behavior_is_not_a_vote(self):
        doc = replay()
        result = doc['results']['chat']
        rank = result['number_rank']
        self.assertEqual(rank['fusion']['behavioral_candidate'], 'a')
        self.assertEqual(rank['fusion']['classifications'], {'insufficient_data': 2})
        self.assertIsNone(rank['decision'])
        self.assertEqual(result['candidate'], probes.UNKNOWN)
        self.assertEqual(report.protocol_state(result, 'a'), 'strong')
        self.assertEqual(report.protocol_state(result, 'b'), 'insufficient')
        self.assertEqual(report.overall_state(doc, ['confirm', 'strong']), 'strong')
        for state in ('error', 'mismatch', 'insufficient'):
            self.assertEqual(report.overall_state(doc, [state, 'strong']), state)
        page = simple_part(report.render(doc))
        self.assertIn(report.VERDICTS['strong'][0], hero(page))
        for text in ('Top-3', 'Native: a — 2/2', 'Hellinger: b — 2/2', 'Hybrid', 'Fusion',
                     'Отрыв &lt; 0.005', 'не вероятность подлинности'):
            self.assertIn(text, page)

    def test_refusals(self):
        for case in (dict(count=1), dict(repeat=True), dict(incomplete=True), dict(stopped=True),
                     dict(probability=.98999), dict(scope=None), dict(alias=True),
                     dict(model='unknown'), dict(model='b'), dict(h_decision='b')):
            with self.subTest(case=case):
                doc = replay(**case)
                result = doc['results']['chat']
                rank = result['number_rank']
                self.assertIsNone(rank['fusion']['behavioral_status'])
                self.assertNotEqual(report.protocol_state(result, doc['model']), 'strong')
                self.assertIsNone(rank['decision'])
                self.assertTrue(all(r['fusion']['decision'] is None for r in rank['series']))

    def test_inconsistent_saved_summary(self):
        source = replay()['results']['chat']
        for key, value in [('probability', .8), ('probability', True), ('probability_scope', None),
                           ('hellinger_decision', 'b'), ('probe_check', {}), ('round', 1),
                           ('fusion', None), ('ranking', []), ('components', None)]:
            with self.subTest(key=key):
                data = copy.deepcopy(source)
                data['number_rank']['series'][1][key] = value
                self.assertEqual(report.protocol_state(data, 'a'), 'insufficient')
        for path in ('components.native.decision', 'components.native.candidate',
                     'components.hellinger.decision', 'fusion.channels.native.decision',
                     'fusion.channels.hellinger.decision'):
            with self.subTest(path=path):
                data = copy.deepcopy(source)
                obj = data['number_rank']['series'][1]
                *keys, field = path.split('.')
                for key in keys:
                    obj = obj[key]
                obj[field] = 'b'
                self.assertEqual(report.protocol_state(data, 'a'), 'insufficient')
        source['rows'].pop()
        self.assertEqual(report.protocol_state(source, 'a'), 'insufficient')

    def test_normalized_fusion_identity(self):
        doc = replay(model='provider/a', h_decision='a')
        result = doc['results']['chat']
        self.assertEqual(result['number_rank']['fusion']['classifications'], {'identified': 2})
        self.assertEqual(report.protocol_state(result, doc['model']), 'confirm')
        self.assertEqual(report.protocol_state(result, 'provider/b'), 'mismatch')
        result['issues'].append('Возможна смена маршрута')
        self.assertEqual(report.protocol_state(result, doc['model']), 'mismatch')
        self.assertNotIn('кандидат — a', hero(report.render(doc)))

    def test_accepted_and_unknown(self):
        for model, status in [('a', 'identified'), ('b', 'probable_substitution'), ('unknown', 'unknown_model')]:
            rank = replay(model=model, h_decision='a')['results']['chat']['number_rank']
            self.assertEqual(rank['decision'], 'a')
            self.assertEqual(rank['fusion']['classifications'], {status: 2})
            self.assertIsNone(rank['fusion']['behavioral_status'])
            for s in rank['series']:
                self.assertEqual(s['fusion']['decision'], 'a' if model == 'a' else None)

    def test_old_hybrid_and_escaping(self):
        doc = replay()
        rank = doc['results']['chat']['number_rank']
        del rank['fusion']
        for s in rank['series']:
            del s['fusion'], s['components']['hellinger']['ranking']
            s['ranking'][0]['model'] = '<img src=x>'
        page = simple_part(report.render(doc))
        self.assertIn('Недостаточно доказательств', hero(page))
        self.assertIn('&lt;img src=x&gt;', page)
        self.assertNotIn('<img', page)


class RelayReplay(unittest.TestCase):
    @unittest.skipUnless(RELAY.exists() and CHECKPOINT.exists(), 'Локальные измерения Relay отсутствуют')
    def test_saved_rows(self):
        doc = json.loads(RELAY.read_bytes())
        chat = doc['results']['chat']
        saved = chat['number_rank']['series']
        rows = [e['row'] for e in json.loads(CHECKPOINT.read_bytes())['entries']]
        self.assertEqual((len(rows), sum(r['status'] == 'ok' for r in rows)), (74, 74))
        self.assertTrue(chat['rows'] == rows, 'Строки отчёта отличаются от checkpoint')
        bank = dubias.load_bank(dubias.default_bank_path())
        backend = dubias_backends.select('hybrid', bank=bank)
        with patch('stinger.request', side_effect=AssertionError('Сеть запрещена')):
            result = engine.analyze(doc, backend=backend)['results']['chat']
        rank = result['number_rank']
        self.assertIsNone(rank['decision'])
        self.assertEqual(len(rank['series']), 3)
        for i, (old, new) in enumerate(zip(saved, rank['series'], strict=True), 1):
            group = [r for r in rows if r.get('sequence') and r['round'] == i]
            h = dubias.rank([r['sequence'] for r in group], bank)
            top = h['ranking'][:3]
            self.assertEqual([len(r['sequence']) for r in group], [299 if i == 1 else 300, 311, 323])
            self.assertEqual([r['model'] for r in top[:2]], ['gpt-6-astra', 'gpt-6.3-astra'])
            self.assertEqual(new['components']['hellinger']['ranking'][:3], top)
            self.assertLessEqual(top[0]['distance'], h['distance_threshold'])
            self.assertLess(h['margin'], h['minimum_margin'])
            self.assertEqual(new['fusion']['classification'], 'insufficient_data')
            self.assertEqual(new['native_decision'], 'gpt-6.3-astra')
            self.assertAlmostEqual(new['probability'], old['probability'], places=10)
            self.assertIsNone(h['decision'])
            self.assertIsNone(new['decision'])
        self.assertEqual(doc['generation'], {})
        self.assertTrue(all(r['kind'] == 'plain' for r in rows if r.get('sequence')))
        batches = bank['models'][doc['model']]['batches']
        self.assertEqual({(b['request']['format'], b['request']['reasoning_effort'], b['request']['stream'])
                          for b in batches}, {('responses', level, True) for level in ('low', 'xhigh', 'max')})
        self.assertEqual(report.protocol_state(result, doc['model']), 'strong')
        page = simple_part(report.render(doc))
        self.assertIn(report.VERDICTS['strong'][0], hero(page))
        self.assertIn('Лидер Native: gpt-6.3-astra — 3/3', page)
        self.assertIn('Лидер Hellinger: gpt-6-astra — 3/3', page)
        self.assertEqual(page.count('меньше минимума 0.005'), 3)
