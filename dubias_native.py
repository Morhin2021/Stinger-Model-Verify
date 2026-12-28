"""Альтернативный offline-backend: порт алгоритма Dubias на стандартную библиотеку Python.

Алгоритм повторяет закреплённый upstream-срез (shared-detector-v2: числовой парсер,
признаковые блоки, взвешенный ансамбль ранжирования, shortlist-rerank по 4 лучшим
идентичностям, гейт формы последовательности и температурная калибровка).
Оригинал: https://github.com/Ikaleio/dubias, MIT, Copyright (c) 2026 xqy2006.
Сеть не используется: бинарные и JSON-входы читаются из закреплённого локального
bare-репозитория и сверяются по SHA-256.
"""
from array import array
from collections import OrderedDict, defaultdict
from hashlib import sha256
import itertools
import json
import math
from operator import mul
import re
import struct
import sys

import dubias

COMMIT = dubias.COMMIT
SOURCE = dubias.SOURCE
SCHEMA = "shared-detector-v2"
CONFIDENCE_SCHEMA = "shared-confidence-v2"
CALIBRATION_METHOD = "ranking-temperature"
VALUE_MIN, VALUE_MAX = 1, 355
DIMENSION = VALUE_MAX - VALUE_MIN + 1
ALPHA = 0.5
POSITIONAL_WEIGHTS = (0.6, 0.15, 0.125, 0.125)
BLOCK_SCALES = (math.sqrt(0.75), math.sqrt(0.25))
NEAREST = 7
AUTOCORRELATION_LIMIT = -0.23
SMALL_STEP_LIMIT = 0.05
NEARBY_PAIR_LIMIT = 0.07
NEARBY_PAIR_LIMIT_RERANK = 0.08
MAX_SAFE_INTEGER = 2 ** 53 - 1

# SHA-256 закреплённых входов активного среза. Не смешиваются с HASHES
# банка Hellinger, чтобы не менять его производный дайджест.
_READABLE = (
    "data/shared_detector.bin",
    "data/unified_bank.json",
    "sdk/conformance/analyze.json",
    "holdout/manifest.json",
    "holdout/samples.jsonl",
    "data/unified_reference.jsonl",
)
HASHES = {path: dubias.HASHES[path] for path in _READABLE}


def digest(value):
    return sha256(value).hexdigest()


def _revision(revision=None):
    commit, hashes, _ = dubias.resolve_revision(revision)
    return commit, hashes


def read_blob(repo, path, revision=None):
    """Чтение закреплённого Git-объекта с независимой проверкой SHA-256."""
    if path not in _READABLE:
        raise ValueError("Unpinned input")
    commit, hashes = _revision(revision)
    return dubias.pinned_blob(repo, path, hashes, commit)


def decode_detector(data):
    """Декодер shared_detector.bin: u32 LE длина заголовка, JSON, float32 по байтовым плоскостям."""
    if len(data) < 4:
        raise ValueError("Truncated detector data.")
    (header_length,) = struct.unpack_from("<I", data, 0)
    if 4 + header_length > len(data):
        raise ValueError("Truncated detector data.")
    start = (4 + header_length + 3) // 4 * 4
    size = len(data) - start
    if size < 0 or size % 4 or size == 0:
        raise ValueError("Truncated detector data.")
    count = size // 4
    planes = [data[start + b * count:start + (b + 1) * count] for b in range(4)]
    floats = array("f")
    floats.frombytes(bytes(itertools.chain.from_iterable(zip(*planes))))
    if sys.byteorder != "little":
        floats.byteswap()

    def expand(value):
        if "$f32" in value:
            offset, length = value["$f32"], value["n"]
            return floats[offset:offset + length]
        return value

    return json.loads(bytes(data[4:4 + header_length]).decode("utf-8"), object_hook=expand)


_DIGITS = re.compile(r"[0-9]+")
_SIGNED = re.compile(r"-?[0-9]+")
_LETTERS = set()


def _value(digits):
    if len(digits) > 3:
        digits = digits.lstrip("0")
        if len(digits) > 3:
            return -1
    return int(digits) if digits else 0


def _has_letter(separator):
    for ch in separator:
        if ch.isalpha():
            return True
    return False


def parse_numbers(text):
    """Числа 1..355 самого длинного непрерывного фрагмента ответа."""
    text = str(text)
    best, current, previous_end = [], [], 0
    for match in _DIGITS.finditer(text):
        start = match.start()
        if current and start > previous_end and _has_letter(text[previous_end:start]):
            if len(current) > len(best):
                best = current
            current = []
        value = _value(match.group())
        if VALUE_MIN <= value <= VALUE_MAX:
            current.append(value)
        previous_end = match.end()
    return current if len(current) > len(best) else best


def raw_out_of_range_count(text):
    text = str(text)
    total = 0
    for match in _SIGNED.finditer(text):
        digits = match.group()
        if digits[0] == "-":
            total += 1
        else:
            value = _value(digits)
            if value == 0 or value < 0 or value > VALUE_MAX:
                total += 1
    return total


def minimum_numbers(expected):
    return max(80, math.ceil(expected * 0.55))


# --- элементарные операции над одной строкой (ответом) ---

def _dot(left, right):
    return sum(map(mul, left, right))


def _mean(values):
    return sum(values) / len(values) if values else 0.0


def _std(values):
    n = len(values)
    if not n:
        return 0.0
    mean = sum(values) / n
    return math.sqrt(sum((value - mean) ** 2 for value in values) / n)


def _z_vector(values):
    n = len(values)
    mean = sum(values) / n
    scale = math.sqrt(sum((value - mean) ** 2 for value in values) / n)
    scale = max(scale, 1e-12)
    return [(value - mean) / scale for value in values]


def _norm_vector(values):
    length = max(math.sqrt(_dot(values, values)), 1e-12)
    return [value / length for value in values]


def _median(values):
    ordered = sorted(values)
    n = len(ordered)
    if n % 2:
        return ordered[n // 2]
    return (ordered[n // 2 - 1] + ordered[n // 2]) / 2


def _sign(value):
    return (value > 0) - (value < 0)


# --- признаки частот (frequency_features) ---

def frequency_features(seqs):
    """Сглаженные Хеллингеровы гистограммы: 355 частот и 74 упорядоченных бина."""
    result = []
    for seq in seqs:
        n = len(seq)
        counts = [0.0] * DIMENSION
        for value in seq:
            counts[value - 1] += 1.0
        total = sum(counts) + ALPHA * DIMENSION
        frequency = [math.sqrt((count + ALPHA) / total) for count in counts]
        base, extra = divmod(n, 4)
        sizes = [base + (1 if k < extra else 0) for k in range(4)]
        cuts = (sizes[0], sizes[0] + sizes[1], sizes[0] + sizes[1] + sizes[2])
        blocks = [0.0] * 64
        digits = [0.0] * 10
        quarter = 0
        for position, value in enumerate(seq):
            while quarter < 3 and position >= cuts[quarter]:
                quarter += 1
            bin_index = 16 * quarter + (value - 1) * 16 // DIMENSION
            blocks[bin_index] += 1.0
            digits[value % 10] += 1.0
        ordered = []
        for quarter in range(4):
            part = blocks[16 * quarter:16 * quarter + 16]
            part_total = sum(part) + ALPHA * 16
            ordered.extend(math.sqrt((count + ALPHA) / part_total) for count in part)
        digit_total = sum(digits) + ALPHA * 10
        ordered.extend(math.sqrt((count + ALPHA) / digit_total) for count in digits)
        result.append((frequency, ordered))
    return result


# --- позиционные признаки (positional.ts) ---

def _position_basis():
    centres = [1 + j * 354 / 23 for j in range(24)]
    rows = []
    for value in range(1, 356):
        row = [math.exp(-0.5 * ((value - centre) / 20) ** 2) for centre in centres]
        row.extend(1.0 if value % 10 == digit else 0.0 for digit in range(10))
        rows.append(row)
    return rows


_POSITION_BASIS = _position_basis()


def _position_kernel(seq):
    n = len(seq)
    weights = [[0.0, 0.0, 0.0] for _ in range(355)]
    for position, value in enumerate(seq):
        t = (position + 0.5) * 2 / n - 1
        target = weights[value - 1]
        target[0] += t
        target[1] += 0.5 * (3 * t * t - 1)
        target[2] += 0.5 * (5 * t * t * t - 3 * t)
    projected = [[0.0, 0.0, 0.0] for _ in range(34)]
    for value_index in range(355):
        value_weights = weights[value_index]
        if not (value_weights[0] or value_weights[1] or value_weights[2]):
            continue
        row = _POSITION_BASIS[value_index]
        w0, w1, w2 = value_weights
        for basis in range(34):
            coefficient = row[basis]
            if coefficient:
                cell = projected[basis]
                cell[0] += coefficient * w0
                cell[1] += coefficient * w1
                cell[2] += coefficient * w2
    return [item / n for cell in projected for item in cell]


def _centred_transitions(symbols, n, bins):
    total_bins = bins * bins
    counts = [0.5] * total_bins
    for index in range(n - 1):
        counts[symbols[index] * bins + symbols[index + 1]] += 1.0
    factor = 1.0 / (n - 1 + 0.5 * total_bins)
    joint = [[counts[row * bins + column] * factor for column in range(bins)] for row in range(bins)]
    row_sums = [sum(row) for row in joint]
    column_sums = [sum(joint[row][column] for row in range(bins)) for column in range(bins)]
    return [
        joint[row][column] - row_sums[row] * column_sums[column]
        for row in range(bins)
        for column in range(bins)
    ]


def _sequence_features(seq):
    """Четвёртый позиционный блок (220 признаков) в порядке детектора."""
    n = len(seq)
    mean = sum(seq) / n
    centered = [value - mean for value in seq]
    spread = math.sqrt(sum(value * value for value in centered) / n)
    scale = max(spread, 1.0)
    s = [value / scale for value in centered]
    out = []
    for lag in (1, 2, 3, 5, 8, 13, 21, 34):
        length = n - lag
        if length <= 0:
            out.extend([0.0] * 6)
            continue
        product = 0.0
        step = 0.0
        positive = equal = small5 = small20 = 0
        for index in range(length):
            product += s[index + lag] * s[index]
            difference = seq[index + lag] - seq[index]
            absolute = abs(difference)
            step += absolute / 355
            if difference > 0:
                positive += 1
            if difference == 0:
                equal += 1
            if absolute <= 5:
                small5 += 1
            if absolute <= 20:
                small20 += 1
        out.extend([product / length, step / length, positive / length, equal / length,
                    small5 / length, small20 / length])
    bins8 = [max(value - 1, 0) * 8 // 355 for value in seq]
    bins10 = [value % 10 for value in seq]
    out.extend(_centred_transitions(bins8, n, 8))
    out.extend(_centred_transitions(bins10, n, 10))
    deltas = [seq[index + 1] - seq[index] for index in range(n - 1)]
    if n >= 2:
        signs = [_sign(value) for value in deltas]
        out.append(sum(1 for index in range(n - 2) if signs[index + 1] == signs[index]) / (n - 2))
        out.append(sum(1 for index in range(n - 2) if deltas[index + 1] == deltas[index]) / (n - 2))
        out.append(sum(1 for value in deltas if value % 10 == 0) / (n - 1))
        steps = [abs(s[index + 1] - s[index]) for index in range(n - 1)]
        out.append(sum(1 for value in steps if value > 1) / (n - 1))
        out.append(sum(1 for value in steps if value > 2) / (n - 1))
    else:
        out.extend([0.0] * 5)
    buckets = [max(value - 1, 0) * 16 // 355 for value in seq]
    for width in (4, 8, 16):
        count = n - width + 1
        if count <= 0:
            out.append(0.0)
            continue
        total = 0.0
        for start in range(count):
            window = sorted(buckets[start:start + width])
            distinct = 1 + sum(1 for index in range(1, width) if window[index] != window[index - 1])
            total += distinct / width
        out.append(total / count)
    return out


def positional_features(seqs):
    frequency = frequency_features(seqs)
    result = []
    for seq, (histogram, ordered) in zip(seqs, frequency):
        result.append((histogram, ordered, _position_kernel(seq), _sequence_features(seq)))
    return result


# --- описатели последовательности для rerank (порядок sdk/rust/src/rerank/sequence.rs) ---

class Occurrences:
    __slots__ = ("n", "count", "k", "first", "last", "repeated", "midrank", "rank", "gaps")

    def __init__(self, seq):
        n = len(seq)
        self.n = n
        count = [0] * 356
        for value in seq:
            count[value] += 1
        self.count = count
        self.k = sum(1 for value in count[1:] if value > 0)
        first = [n] * 356
        last = [-1] * 356
        for position, value in enumerate(seq):
            if first[value] == n:
                first[value] = position
            last[value] = position
        self.first, self.last = first, last
        self.repeated = [position > first[value] for position, value in enumerate(seq)]
        cumulative = [0] * 356
        running = 0
        for value in range(356):
            running += count[value]
            cumulative[value] = running
        self.midrank = [(cumulative[value] - 0.5 * count[value]) / n for value in seq]
        order = sorted(range(n), key=lambda position: (seq[position], position))
        rank = [0.0] * n
        for sorted_index, position in enumerate(order):
            rank[position] = (sorted_index + 0.5) / n
        self.rank = rank
        gaps = [0.0] * max(n - 1, 0)
        for sorted_index in range(1, n):
            position = order[sorted_index]
            if position > first[seq[position]]:
                gaps[sorted_index - 1] = (position - order[sorted_index - 1]) / n
        self.gaps = gaps

    def recurrence(self, seq):
        n = self.n
        count = self.count
        repeated = self.repeated
        out = [(n - self.k) / n]
        first_repeat = next((position for position, flag in enumerate(repeated) if flag), n)
        out.append(first_repeat / n)
        out.extend(sum(1 for value in count[1:] if value == target) / n for target in (1, 2, 3))
        out.append(sum(1 for value in count[1:] if value >= 4) / n)
        quarter_counts = [0, 0, 0, 0]
        for position, flag in enumerate(repeated):
            if flag:
                quarter_counts[min(3, position * 4 // n)] += 1
        out.extend(value / n for value in quarter_counts)
        gaps = self.gaps
        positive = [gap for gap in gaps if gap > 0]
        for limit in (0.05, 0.1, 0.25, 0.5, 0.75, 1.0):
            out.append(sum(1 for gap in positive if gap <= limit) / n)
        out.append(sum(gaps) / max(n - self.k, 1))
        out.append(sum(value * (value - 1) for value in count[1:]) / n)
        return out

    def coverage(self, seq):
        n = self.n
        first, last, count = self.first, self.last, self.count
        out = []
        for fraction in (0.125, 0.25, 0.5, 0.75):
            m = int(round(n * fraction))
            front_values = [value for value in range(1, 356) if first[value] < m]
            front = len(front_values)
            out.extend([
                front / self.k,
                sum(1 for value in front_values if count[value] > 1) / self.k,
                (sum(count[value] for value in front_values) - m) / (n - m),
                sum(1 for value in seq[:m] if value % 5 == 0) / m,
                sum(1 for value in seq[:m] if value % 10 == 0) / m,
                _std(seq[:m]),
                sum(1 for value in seq[:m] if value < 100) / m,
            ])
        for shift in (0, 8, 16, 32):
            bins = [0] * 13
            for value in seq:
                bins[(value + shift) // 32] += 1
            used = sum(1 for value in bins if value > 0)
            compact = [value for value in bins if value > 0]
            compact.extend([0] * (13 - used))
            out.extend([
                _std(compact[:used]),
                sum(abs(compact[index] - compact[index - 1]) for index in range(1, used)) / max(used - 1, 1),
                max(bins) / n,
            ])
        return out

    def novelty(self):
        n, k = self.n, self.k
        first, last, count = self.first, self.last, self.count
        max_count = max(count)
        out = []
        repeated_values = [value for value in range(1, 356) if count[value] > 1]
        single_values = [value for value in range(1, 356) if count[value] == 1]
        for eighth in range(1, 8):
            m = int(round(n * eighth / 8))
            miss_by_count = [1.0] * (max_count + 1)
            product = 1.0
            for copies in range(1, max_count + 1):
                product *= max((n - m) - (copies - 1), 0) / max(n - (copies - 1), 1)
                miss_by_count[copies] = product
            expected = 0.0
            for value in range(1, 356):
                c = count[value]
                if c:
                    expected += 1 - miss_by_count[c]
            front_values = [value for value in range(1, 356) if first[value] < m]
            end_values = [value for value in range(1, 356) if last[value] >= n - m]
            front_flags = {value: first[value] < m for value in range(1, 356)}
            end_flags = {value: last[value] >= n - m for value in range(1, 356)}
            repeated_flags = {value: count[value] > 1 for value in range(1, 356)}
            out.extend([
                (len(front_values) - expected) / n,
                (len(end_values) - expected) / n,
                sum(1 for value in front_values if repeated_flags[value]) / k,
                sum(1 for value in end_values if repeated_flags[value]) / k,
                sum(1 for value in range(1, 356) if front_flags[value] and end_flags[value]) / k,
                sum(1 for value in front_values if not repeated_flags[value]) / k,
            ])
        first_scaled = {value: first[value] / n for value in range(1, 356)}
        for selected, values in (("single", single_values), ("repeated", repeated_values)):
            out.extend([
                len(values) / n,
                sum(abs(value - 178) for value in values) / n,
                sum(1 for value in values if value % 5 == 0) / n,
                sum(first_scaled[value] for value in values) / n,
                sum((first_scaled[value] - 0.5) ** 2 for value in values) / n,
                sum((value - 178) * first_scaled[value] for value in values) / n,
            ])
        return out


def _turns(deltas):
    return [1.0 if deltas[index] * deltas[index + 1] < 0 else 0.0 for index in range(len(deltas) - 1)]


def _direction(seq):
    n = len(seq)
    deltas = [seq[index + 1] - seq[index] for index in range(n - 1)]
    absolute = [abs(value) for value in deltas]
    signs = [_sign(value) for value in deltas]
    turns = _turns(deltas)
    out = []
    tendency = _mean(turns)
    prefix = [0.0]
    for value in turns:
        prefix.append(prefix[-1] + value)
    for width in (2, 3, 4, 6, 9):
        starts = len(prefix) - width
        runs = [(prefix[index + width] - prefix[index]) / width for index in range(max(starts, 0))]
        all_turns = sum(1 for value in runs if value == 1) / max(starts, 1)
        out.extend([
            all_turns,
            all_turns - tendency ** width,
            sum(1 for value in runs if value == 0) / max(starts, 1),
            _std(runs),
        ])
    mean_absolute = sum(absolute) / max(n - 1, 1)
    centered = [value - mean_absolute for value in absolute]
    for lag in (1, 2, 3, 4, 6, 8):
        length = n - 1 - lag
        if length <= 0:
            out.extend([0.0, 0.0])
            continue
        out.append(sum(signs[index] * signs[index + lag] for index in range(length)) / length)
        out.append(sum(centered[index] * centered[index + lag] for index in range(length)) / length)
    for low, high in ((0, 50), (50, 100), (100, 200), (200, 356)):
        hits = [absolute[index] >= low and absolute[index] < high for index in range(n - 2)]
        hit_count = sum(hits)
        turn_sum = sum(turns[index] for index in range(n - 2) if hits[index])
        out.extend([
            (turn_sum + 0.5) / (hit_count + 1),
            sum(1 for index in range(n - 2) if hits[index] and absolute[index + 1] < high) / (n - 2),
            sum(1 for index in range(n - 2)
                if hits[index] and abs(seq[index + 2] - seq[index]) <= 20) / (n - 2),
        ])
    return out


def _ranks(rank, n):
    out = []
    for lag in (1, 2, 3, 4, 5, 8, 10, 16):
        length = n - lag
        if length <= 0:
            out.extend([0.0] * 5)
            continue
        delta = [abs(rank[index + lag] - rank[index]) for index in range(length)]
        out.extend([
            sum(delta) / length,
            _std(delta),
            sum(1 for value in delta if value < 0.05) / length,
            sum(1 for value in delta if value > 0.5) / length,
            sum(1 for value in delta if value > 0.8) / length,
        ])
    low = list(rank)
    high = list(rank)
    for width in (2, 4, 8, 16, 32):
        half = width // 2
        low = [min(low[index], low[index + half]) for index in range(len(low) - half)]
        high = [max(high[index], high[index + half]) for index in range(len(high) - half)]
        if width == 2:
            continue
        spread = [high[index] - low[index] for index in range(len(low))]
        moving, deviation = _window_stats(rank, width)
        out.extend([
            _std(moving),
            sum(spread) / len(spread),
            _std(deviation),
            _std(spread),
        ])
    return out


def _window_stats(values, width):
    means, deviations = [], []
    for start in range(len(values) - width + 1):
        window = values[start:start + width]
        mean = sum(window) / width
        means.append(mean)
        deviations.append(math.sqrt(max(0.0, sum(value * value for value in window) / width - mean * mean)))
    return means, deviations


def _arithmetic(seq):
    n = len(seq)
    delta = [abs(seq[index + 1] - seq[index]) for index in range(n - 1)]
    sums = [seq[index + 1] + seq[index] for index in range(n - 1)]
    differences = [delta[index + 1] - delta[index] for index in range(n - 2)]
    out = []
    for modulus in (2, 3, 5, 7, 10, 20, 25, 50, 100):
        out.extend([
            sum(1 for value in delta if value % modulus == 0) / (n - 1),
            sum(1 for value in sums if value % modulus == 0) / (n - 1),
            sum(1 for value in seq if value % modulus == 0) / n,
            sum(1 for value in differences if value % modulus == 0) / (n - 2),
        ])
    for lag in (1, 2, 3, 5, 10):
        length = n - lag
        if length <= 0:
            out.extend([0.0] * 4)
            continue
        for modulus in (10, 100):
            out.append(sum(1 for index in range(length)
                           if seq[index] // modulus == seq[index + lag] // modulus) / length)
        for modulus in (10, 100):
            out.append(sum(1 for index in range(length)
                           if seq[index] % modulus == seq[index + lag] % modulus) / length)
    return out


def _placement(seq):
    n = len(seq)
    first = [0.0] * 356
    second = [0.0] * 356
    for position, value in enumerate(seq):
        t = 2 * position / (n - 1) - 1
        first[value] += t
        second[value] += 1.5 * t * t - 0.5
    return first + second


def _motion(seq, midrank):
    n = len(seq)
    values = (midrank, [(value - 1) / 354 for value in seq])
    length = n - 2
    out = []
    for v in values:
        previous = v[:-2]
        middle = v[1:-1]
        end = v[2:]
        d = [middle[index] - previous[index] for index in range(length)]
        step = [end[index] - middle[index] for index in range(length)]
        turn = [1.0 if d[index] * step[index] < 0 else 0.0 for index in range(length)]
        residual = [turn[index] - (middle[index] if d[index] > 0 else 1 - middle[index])
                    for index in range(length)]
        size = [abs(step[index]) - (0.5 - middle[index] + middle[index] * middle[index])
                for index in range(length)]
        for z in (residual, size):
            out.extend([sum(z) / length, _std(z)])
            out.extend(sum(z[index] * factor[index] for index in range(length)) / length
                       for factor in (
                           [abs(value) for value in d],
                           [abs(value - 0.5) for value in middle],
                           [1.0 if value > 0 else 0.0 for value in d],
                           middle,
                           [1.0 if abs(value) < 0.25 else 0.0 for value in d],
                       ))
        out.extend([
            sum(1 for index in range(length) if abs(end[index] - previous[index]) < abs(d[index])) / length,
            sum((previous[index] - end[index]) * _sign(d[index]) for index in range(length)) / length,
            sum(turn[index] * abs(step[index]) for index in range(length)) / length,
            sum((1 - turn[index]) * abs(step[index]) for index in range(length)) / length,
            sum(abs(step[index] + d[index]) for index in range(length)) / length,
            sum(abs(step[index]) - abs(d[index]) * turn[index] for index in range(length)) / length,
        ])
        for lag in (1, 2, 3, 5, 10):
            target = length - lag
            if target <= 0:
                out.extend([0.0, 0.0, 0.0])
                continue
            out.extend([
                sum(residual[index] * residual[index + lag] for index in range(target)) / target,
                sum(size[index] * size[index + lag] for index in range(target)) / target,
                sum(size[index + lag] * residual[index] for index in range(target)) / target,
            ])
    return out


def _neighborhood(seq):
    n = len(seq)
    out = []
    for width in (3, 6, 12, 24, 48):
        length = n - width
        rank_values = []
        lower_values = []
        upper_values = []
        probability = []
        equal_any = []
        deviations = []
        for start in range(length):
            y = seq[start + width]
            past = seq[start:start + width]
            below = [y - value for value in past if value < y]
            above = [value - y for value in past if value > y]
            equal = any(value == y for value in past)
            lower = min(y, min(below) if below else y)
            upper = min(356 - y, min(above) if above else 356 - y)
            rank = sum(1 for value in past if value < y) / width
            rank_values.append(rank)
            lower_values.append(lower)
            upper_values.append(upper)
            probability.append(lower / (lower + upper))
            equal_any.append(1.0 if equal else 0.0)
            window = past
            mean = sum(window) / width
            deviation = math.sqrt(max(0.0, sum(value * value for value in window) / width - mean * mean))
            deviations.append(abs(y - mean) / max(deviation, 1.0))
        out.append(_std(rank_values))
        out.extend([
            sum(1 for value in rank_values if value == 0) / length,
            sum(1 for value in rank_values if value == 1) / length,
            sum(abs(value - 0.5) for value in rank_values) / length,
            sum(abs(value - 0.5) for value in probability) / length,
            sum(1 for value in probability if value < 0.1) / length,
            sum(1 for value in probability if value > 0.9) / length,
            sum((lower_values[index] + upper_values[index]) * width / 355 for index in range(length)) / length,
            sum(min(lower_values[index], upper_values[index]) * width / 355 for index in range(length)) / length,
            sum(equal_any) / length,
            sum(deviations) / length,
            sum(1 for value in deviations if value > 1) / length,
        ])
    return out


def _variation(seq):
    n = len(seq)
    absolute = [abs(seq[index + 1] - seq[index]) for index in range(n - 1)]
    turn = _turns([seq[index + 1] - seq[index] for index in range(n - 1)])
    out = []
    for width in (16, 48):
        _, deviation = _window_stats(seq, width)
        columns = [deviation[::4]]
        series = (
            (absolute, width - 1),
            ([1.0 if value <= 20 else 0.0 for value in absolute], width - 1),
            (turn, width - 2),
            ([1.0 if value % 5 == 0 else 0.0 for value in seq], width),
            ([1.0 if value < 100 else 0.0 for value in seq], width),
            ([1.0 if value <= 22 or value >= 334 else 0.0 for value in seq], width),
        )
        for values, window_width in series:
            starts = range(0, len(values) - window_width + 1, 4)
            columns.append([sum(values[start:start + window_width]) / window_width for start in starts])
        count = (n - width) // 4 + 1
        z = [[columns[column][index] for column in range(7)] for index in range(count)]
        totals = [sum(row[feature] for row in z) for feature in range(7)]
        half = count // 2
        early = [sum(z[index][feature] for index in range(half)) for feature in range(7)]
        slope = [(totals[feature] - early[feature]) / ((count + 1) // 2)
                 - early[feature] / max(half, 1) for feature in range(7)]
        means = [totals[feature] / count for feature in range(7)]
        covariance = [[sum((z[index][left] - means[left]) * (z[index][right] - means[right])
                           for index in range(count)) for right in range(7)] for left in range(7)]
        sd = [math.sqrt(covariance[feature][feature] / count) for feature in range(7)]
        span = [z[count - 1][feature] - z[0][feature] for feature in range(7)]
        for left in range(7):
            out.extend([means[left], sd[left], span[left], slope[left]])
            for right in range(left + 1, 7):
                out.append(covariance[left][right] / (count - 1))
    return out


def _summary(seq):
    n = len(seq)
    u = [(value - 178) / 177 for value in seq]
    q = [abs(value) for value in u]
    deltas = [seq[index + 1] - seq[index] for index in range(n - 1)]
    absolute = [abs(value) for value in deltas]
    turns = _turns(deltas)
    return [
        sum(u) / n,
        _std(u),
        sum(q) / n,
        sum(value ** 3 for value in q) / n,
        sum(value ** 6 for value in q) / n,
        sum(1 for value in q if value > 0.75) / n,
        sum(1 for value in q if value > 0.9) / n,
        sum(1 for value in seq if value % 2 == 1) / n,
        sum(1 for value in seq if value % 5 == 0) / n,
        sum(1 for value in seq if value % 10 == 0) / n,
        sum(turns) / (n - 2),
        sum(1 for index in range(n - 3) if turns[index] * turns[index + 1] > 0) / (n - 3),
        sum(absolute) / (n - 1) / 355,
        sum(1 for value in absolute if value <= 20) / (n - 1),
        sum(1 for value in absolute if value > 200) / (n - 1),
        sum(1 for value in absolute if value > 280) / (n - 1),
    ]


def _transitions(seq):
    n = len(seq)
    bins = [max(value - 1, 0) // 71 for value in seq]
    pairs = []
    for lag in range(2, 6):
        counts = [0.0] * 25
        for index in range(n - lag):
            counts[5 * bins[index] + bins[index + lag]] += 1.0
        pairs.extend(count / (n - lag) for count in counts)
    triples = [0.0] * 125
    moves = [0.0] * 24
    deltas = [seq[index + 1] - seq[index] for index in range(n - 1)]
    for index in range(n - 2):
        triples[25 * bins[index] + 5 * bins[index + 1] + bins[index + 2]] += 1.0
        turn = 1 if deltas[index] * deltas[index + 1] < 0 else 0
        move = 6 * (abs(deltas[index]) * 4 // 355) + 3 * turn + abs(deltas[index + 1]) * 3 // 355
        moves[move] += 1.0
    return [pairs, [count / (n - 2) for count in triples], [count / (n - 2) for count in moves]]


def _shape_features(seq):
    n = len(seq)
    deltas = [seq[index + 1] - seq[index] for index in range(n - 1)]
    absolute = [abs(value) for value in deltas]
    turns = _turns(deltas)
    unique = len(set(seq))
    return [
        sum(seq) / n,
        _std(seq),
        sum(1 for value in seq if value <= 22) / n,
        sum(1 for value in seq if value >= 334) / n,
        sum(1 for value in seq if value < 100) / n,
        sum(1 for value in seq if value % 2 == 1) / n,
        sum(1 for value in seq if value % 10 == 0) / n,
        sum(1 for value in seq if value % 10 == 5) / n,
        (n - unique) / n,
        sum(absolute) / (n - 1),
        _std(absolute),
        sum(1 for value in absolute if value <= 20) / (n - 1),
        sum(1 for value in absolute if value >= 200) / (n - 1),
        sum(1 for value in absolute if value >= 280) / (n - 1),
        sum(turns) / (n - 2),
        sum(1 for index in range(n - 3) if turns[index] * turns[index + 1] > 0) / (n - 3),
        sum(1 for value in absolute if value % 10 == 0) / (n - 1),
        sum(1 for value in absolute if value % 2 == 0) / (n - 1),
    ]


def _describe_row(seq):
    n = len(seq)
    out = list(_shape_features(seq))
    ordered = sorted(seq)
    quantiles = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 0.90, 0.95, 0.975, 0.99)
    for q in quantiles:
        location = (n - 1) * q
        lower = ordered[int(location)]
        upper = ordered[math.ceil(location)]
        out.append(lower + (location % 1) * (upper - lower))
    for k in (5, 10, 20, 40, 80):
        out.extend([
            sum(1 for value in seq if value <= k) / n,
            sum(1 for value in seq if value > 355 - k) / n,
        ])
    out.extend([
        _std(seq),
        sum(abs(value - 178) for value in seq) / n,
        sum((value - 178.0) ** 4 for value in seq) / n,
    ])
    for width in (2, 4, 8, 16, 32):
        length = n - width
        near_values, minimum_gaps, maximum_gaps, spreads, means = [], [], [], [], []
        for start in range(length):
            window = seq[start:start + width + 1]
            target = window[width]
            near = min(50, min(abs(value - target) for value in window[:width]))
            ordered_window = sorted(window)
            gaps = [ordered_window[index + 1] - ordered_window[index] for index in range(width)]
            window_mean = sum(window) / (width + 1)
            window_sd = math.sqrt(max(0.0, sum(value * value for value in window) / (width + 1)
                                      - window_mean * window_mean))
            near_values.append(near)
            minimum_gaps.append(min(gaps))
            maximum_gaps.append(max(gaps))
            spreads.append(window_sd)
            means.append(window_mean)
        out.extend([
            sum(near_values) / length,
            _std(near_values),
            sum(1 for value in near_values if value <= 2) / length,
            sum(1 for value in near_values if value <= 10) / length,
            sum(1 for value in near_values if value <= 20) / length,
            sum(minimum_gaps) / length,
            sum(maximum_gaps) / length,
            sum(spreads) / length,
            _std(means),
        ])
    if n >= 163:
        cuts = (32, 96, n - 64)
    else:
        base = n // 4
        remainder = n % 4
        cuts = (base + min(1, remainder), 2 * base + min(2, remainder), 3 * base + min(3, remainder))
    boundaries = (0,) + cuts + (n,)
    segments = []
    for left, right in zip(boundaries, boundaries[1:]):
        segments.append(_shape_features(seq[left:right]))
    out.extend([segments[0][index] - segments[3][index] for index in range(18)])
    out.extend([segments[1][index] - segments[2][index] for index in range(18)])
    return out


def _describe_blocks(seqs):
    """Сгруппированная (по 3 ответа) дисперсия 123 признаков формы."""
    rows = [_describe_row(seq) for seq in seqs]
    groups = []
    for start in range(0, len(rows), 3):
        triple = rows[start:start + 3]
        group = []
        for feature in range(123):
            values = [row[feature] for row in triple]
            mean = sum(values) / len(values)
            group.append(math.sqrt(sum((value - mean) ** 2 for value in values) / len(values)))
        groups.append(group)
    return groups


def _overlap_features(seqs):
    """Попарное сравнение префиксов внутри групп по три ответа (25 признаков на ответ)."""
    lengths = [len(seq) for seq in seqs]
    result = []
    for index, seq in enumerate(seqs):
        base = (index // 3) * 3
        other = seqs[base + (index - base + 1) % 3]
        other_length = lengths[base + (index - base + 1) % 3]
        row = []
        for prefix in (16, 48, 96, 160, 999):
            u = min(lengths[index], prefix)
            v = min(other_length, prefix)
            m = min(u, v)
            left = seq[:u]
            right = other[:v]
            counts_left = [0] * 356
            counts_right = [0] * 356
            for value in left:
                counts_left[value] += 1
            for value in right:
                counts_right[value] += 1
            equal = sum(1 for position in range(m) if left[position] == right[position])
            close = sum(1 for position in range(m) if abs(left[position] - right[position]) <= 20)
            product = sum(counts_left[value] * counts_right[value] for value in range(1, 356))
            common_min = sum(min(counts_left[value], counts_right[value]) for value in range(1, 356))
            present = sum(1 for value in range(1, 356) if counts_left[value] > 0 or counts_right[value] > 0)
            both = sum(1 for value in range(1, 356) if counts_left[value] > 0 and counts_right[value] > 0)
            row.extend([
                equal / m if m else 0.0,
                close / m if m else 0.0,
                product / (u * v),
                common_min / m if m else 0.0,
                both / present if present else 0.0,
            ])
        result.append(row)
    return result


# --- ансамбль ранжирования (shared-detector.ts) ---

def _matrix(rows):
    return [list(row) for row in rows]


def _params(params):
    return [(list(entry["mean"]), list(entry["scale"])) for entry in params]


def _calibration_tau(detector):
    head = detector.get("calibration")
    binding = head.get("binding") if isinstance(head, dict) else None
    if not isinstance(binding, dict):
        return None
    shortlist_tau = "transition_tau" if detector.get("rerank_version") == 2 else "rerank_tau"
    tau = head.get(shortlist_tau if "rerank" in detector else "tau")
    model_ids = detector.get("model_ids")
    bound_ids = binding.get("model_ids")
    if (head.get("schema") != CONFIDENCE_SCHEMA or head.get("method") != CALIBRATION_METHOD
            or not isinstance(tau, (int, float)) or isinstance(tau, bool) or not math.isfinite(tau)
            or tau < 0.001 or tau > 1000
            or binding.get("base_sha256") != detector.get("base_sha256")
            or binding.get("reference_sha256") != detector.get("source_reference_sha256")
            or not isinstance(bound_ids, list) or not isinstance(model_ids, list)
            or len(bound_ids) != len(model_ids) or bound_ids != model_ids):
        return None
    return tau


def _subtract_basis(vector, basis):
    out = list(vector)
    for row in basis:
        coefficient = _dot(row, vector)
        if coefficient:
            for index in range(len(out)):
                out[index] -= coefficient * row[index]
    return out


def _project_reply(blocks, params, weights):
    out = []
    for block, (mean, scale), weight in zip(blocks, params, weights):
        z = [(value - m) / s for value, m, s in zip(block, mean, scale)]
        length = max(math.sqrt(_dot(z, z)), 1e-12)
        out.extend((value / length) * weight for value in z)
    return out


class _Ranker:
    def __init__(self, detector):
        r = detector["ranker"]
        self.model_ids = list(detector["model_ids"])
        self.head_params = _params(r["head_params"])
        self.full_params = _params(r["full_params"])
        self.lda_weights = _matrix(r["lda_weights"])
        self.lda_bias = list(r["lda_bias"])
        self.references = []
        for rows in r["references"]:
            model_refs = []
            for row in rows:
                vector = list(row)
                model_refs.append((vector, _dot(vector, vector)))
            self.references.append(model_refs)
        h, o = r["bank"]["hellinger"], r["bank"]["ordered_blocks"]
        self.h = (list(h["feature_mean"]), list(h["feature_scale"]),
                  _matrix(h["nuisance_basis"]), _matrix(h["centroids"]))
        self.o = (list(o["feature_mean"]), list(o["feature_scale"]),
                  _matrix(o["nuisance_basis"]), _matrix(o["centroids"]))
        self.environment_centroids = [_matrix(rows) for rows in o["environment_centroids"]]
        self.blend = (r["blend"]["frequency"], r["blend"]["positional"])
        positional = r["positional"]
        self.positional_params = _params(positional["params"])
        self.positional_scales = [math.sqrt(weight) for weight in POSITIONAL_WEIGHTS]
        self.positional_weights = _matrix(positional["weights"])
        self.positional_bias = list(positional["bias"])
        self.tau = _calibration_tau(detector)
        references = detector.get("rerank")
        self.shortlist = (Shortlist(references, detector.get("rerank_version") == 2)
                          if references is not None else None)

    def _nearest(self, query_rows):
        result = []
        for row in query_rows:
            xx = _dot(row, row)
            row_out = []
            for refs in self.references:
                distances = []
                for vector, norm in refs:
                    value = xx + norm - 2 * _dot(row, vector)
                    distances.append(value if value > 0 else 0.0)
                take = min(NEAREST, len(distances))
                if not take:
                    row_out.append(0.0)
                elif len(distances) > take:
                    distances.sort()
                    row_out.append(sum(distances[:take]) / take)
                else:
                    row_out.append(sum(distances) / take)
            result.append(row_out)
        return result

    def _baseline(self, h, o):
        h_mean, h_scale, h_basis, h_centroids = self.h
        o_mean, o_scale, o_basis, o_centroids = self.o
        h_centered = [(h[index] - h_mean[index]) / h_scale[index] for index in range(len(h))]
        h_unit = _norm_vector(_subtract_basis(h_centered, h_basis))
        marginal = [_dot(centroid, h_unit) for centroid in h_centroids]
        o_centered = [(o[index] - o_mean[index]) / o_scale[index] for index in range(len(o))]
        o_norm = _norm_vector(o_centered)
        templates = None
        for environment in self.environment_centroids:
            values = [_dot(centroid, o_norm) for centroid in environment]
            if templates is None:
                templates = values
            else:
                templates = [left if left >= right else right for left, right in zip(templates, values)]
        o_unit = _norm_vector(_subtract_basis(o_centered, o_basis))
        nuisance = [_dot(centroid, o_unit) for centroid in o_centroids]
        ordered = _z_vector([0.5 * a + 0.5 * b for a, b in zip(_z_vector(templates), _z_vector(nuisance))])
        marginal_z = _z_vector(marginal)
        return [0.5 * a + 0.5 * b for a, b in zip(marginal_z, ordered)]

    def rank(self, replies):
        rows = list(replies)
        positions = positional_features(rows)
        prefixes = [row[:128] for row in rows]
        head_blocks = frequency_features(prefixes)
        heads = [_project_reply([freq, ordered], self.head_params, BLOCK_SCALES)
                 for freq, ordered in head_blocks]
        lda_rows = []
        for head in heads:
            raw = [_dot(head, weights) + bias
                   for weights, bias in zip(self.lda_weights, self.lda_bias)]
            lda_rows.append(_z_vector(raw))
        count = len(self.model_ids)
        lda_mean = [sum(row[index] for row in lda_rows) / len(lda_rows) for index in range(count)]
        lda_std = _z_vector(lda_mean)
        full_rows = [_project_reply(blocks[:2], self.full_params, BLOCK_SCALES) for blocks in positions]
        nearest = self._nearest(full_rows)
        near = _z_vector([_median([-nearest[row][model] for row in range(len(rows))])
                          for model in range(count)])
        baselines = [self._baseline(blocks[0], blocks[1]) for blocks in positions]
        base = _z_vector([sum(item[model] for item in baselines) / len(baselines)
                          for model in range(count)])
        frequency = _z_vector([0.5 * lda_std[model] + 0.25 * near[model] + 0.25 * base[model]
                               for model in range(count)])
        positional_rows = []
        for blocks in positions:
            projected = _project_reply(blocks, self.positional_params, self.positional_scales)
            raw = [_dot(projected, weights) + bias
                   for weights, bias in zip(self.positional_weights, self.positional_bias)]
            positional_rows.append(_z_vector(raw))
        positional_mean = [sum(row[model] for row in positional_rows) / len(positional_rows)
                           for model in range(count)]
        positional = _z_vector(positional_mean)
        ranking = [self.blend[0] * frequency[model] + self.blend[1] * positional[model]
                   for model in range(count)]
        if self.shortlist is not None and len(rows) == 3 and min(len(row) for row in rows) >= 80:
            self.shortlist.adjust(ranking, rows, positions)
        if not all(math.isfinite(value) for value in ranking):
            raise ValueError("The ranking produced a non-finite value.")
        return ranking

    def calibrate(self, ranking):
        if self.tau is None or len(ranking) != len(self.model_ids):
            return None
        logits = [self.tau * value for value in ranking]
        peak = max(logits)
        weights = [math.exp(value - peak) for value in logits]
        total = sum(weights)
        return [value / total for value in weights]


# --- shortlist rerank (sdk/rust/src/rerank) ---

def _solve(matrix, rhs):
    n = len(matrix)
    classes = len(rhs[0])
    augmented = [list(matrix[row]) + list(rhs[row]) for row in range(n)]
    for column in range(n):
        pivot_row = max(range(column, n), key=lambda row: abs(augmented[row][column]))
        if augmented[pivot_row][column] == 0.0:
            return None
        if pivot_row != column:
            augmented[column], augmented[pivot_row] = augmented[pivot_row], augmented[column]
        pivot = augmented[column][column]
        base = augmented[column]
        for row in range(column + 1, n):
            factor = augmented[row][column] / pivot
            if factor:
                target = augmented[row]
                for index in range(column, n + classes):
                    target[index] -= factor * base[index]
    solution = [[0.0] * classes for _ in range(n)]
    for row in range(n - 1, -1, -1):
        target = augmented[row]
        for cls in range(classes):
            value = target[n + cls] - sum(target[index] * solution[index][cls]
                                         for index in range(row + 1, n))
            solution[row][cls] = value / target[row]
    return solution


def _unpack(words):
    values = list(words)
    if (not values or not 1 <= values[0] <= 1024
            or not all(math.isfinite(value) for value in values)):
        raise ValueError("Invalid shortlist reference groups.")
    numbers = [int(value) for value in values]
    if any(number != value for number, value in zip(numbers, values)):
        raise ValueError("Invalid shortlist reference groups.")
    groups = numbers[0]
    answers = []
    position = 1
    for _ in range(3 * groups):
        if position >= len(numbers) or not 80 <= numbers[position] <= len(numbers) - position - 1:
            raise ValueError("Invalid shortlist answer length.")
        end = position + 1 + numbers[position]
        answer = numbers[position + 1:end]
        if min(answer) < 1 or max(answer) > 355:
            raise ValueError("Invalid shortlist answer.")
        answers.append(answer)
        position = end
    if position != len(numbers):
        raise ValueError("Trailing shortlist reference data.")
    return answers


def _group_three(rows):
    return [[rows[3 * group + slot] for slot in range(3)] for group in range(len(rows) // 3)]


def _grouped_features(answers, transitions, positions=None):
    """Блоки признаков, сгруппированные по три ответа (groups × slots × dims)."""
    if positions is None:
        positions = positional_features(answers)
    occurrences = [Occurrences(answer) for answer in answers]
    per_answer_blocks = [
        [block for block in positions[index]] for index in range(len(answers))
    ]
    extras = []
    for index, answer in enumerate(answers):
        occurrence = occurrences[index]
        extras.append([
            occurrence.recurrence(answer),
            _direction(answer),
            _ranks(occurrence.rank, len(answer)),
            occurrence.coverage(answer),
            _placement(answer),
            _arithmetic(answer),
            _motion(answer, occurrence.midrank),
            _neighborhood(answer),
            occurrence.novelty(),
            _variation(answer),
            _summary(answer),
        ])
    blocks = []
    for block_index in range(4):
        blocks.append(_group_three([per_answer_blocks[index][block_index]
                                    for index in range(len(answers))]))
    for extra_index in range(11):
        blocks.append(_group_three([extras[index][extra_index] for index in range(len(answers))]))
    blocks.append(_group_three(_overlap_features(answers)))
    blocks.append([[row] for row in _describe_blocks(answers)])
    if transitions:
        transition_rows = [_transitions(answer) for answer in answers]
        for part_index in range(3):
            blocks.append(_group_three([row[part_index] for row in transition_rows]))
    return blocks


class _Fit:
    def __init__(self, candidates, transitions):
        counts = [len(candidate[0]) for candidate in candidates]
        total = sum(counts)
        weights = []
        class_of_row = []
        for class_index, count in enumerate(counts):
            weights.extend([1.0 / count] * count)
            class_of_row.extend([class_index] * count)
        classes = len(counts)
        self.mass = [weight / classes for weight in weights]
        if transitions:
            weight_sum = sum(weights)
            normalizer = [weight / weight_sum for weight in weights]
        else:
            normalizer = [1.0 / total] * total
        prior = [[0.0] * total for _ in range(total)]
        local = [[0.0] * total for _ in range(total)]
        self.blocks = []
        for block_index, parts in enumerate(zip(*candidates)):
            rows = [group for candidate_block in parts for group in candidate_block]
            slots = len(rows[0])
            dim = len(rows[0][0])
            center = [0.0] * dim
            for row_index, group in enumerate(rows):
                factor = normalizer[row_index] / slots
                for reply in group:
                    for dimension in range(dim):
                        center[dimension] += factor * reply[dimension]
            variance = [0.0] * dim
            for row_index, group in enumerate(rows):
                factor = normalizer[row_index] / slots
                for reply in group:
                    for dimension in range(dim):
                        difference = reply[dimension] - center[dimension]
                        variance[dimension] += factor * difference * difference
            scale = []
            for value in variance:
                deviation = math.sqrt(value)
                scale.append(1.0 if deviation < 1e-10 else 1.0 / deviation)
            pooled = []
            for group in rows:
                accumulated = [0.0] * dim
                for reply in group:
                    z = [(reply[dimension] - center[dimension]) * scale[dimension]
                         for dimension in range(dim)]
                    length = max(math.sqrt(_dot(z, z)), 1e-12)
                    for dimension in range(dim):
                        accumulated[dimension] += z[dimension] / length
                inverse = 1.0 / slots
                pooled.append([value * inverse for value in accumulated])
            radial = 10 <= block_index <= 14
            if radial:
                weight = 0.2
                target = local
            else:
                weight = (0.6 * (0.48, 0.12, 0.1, 0.1, 0.2)[block_index]
                          if block_index < 5 else 0.4 / (10 if transitions else 7))
                target = prior
            for left in range(total):
                pooled_left = pooled[left]
                for right in range(left, total):
                    value = weight * _dot(pooled_left, pooled[right])
                    target[left][right] += value
                    if right != left:
                        target[right][left] += value
            self.blocks.append((center, scale, pooled, weight, radial))
        self.norms = [local[index][index] for index in range(total)]
        kernel = [[0.0] * total for _ in range(total)]
        for left in range(total):
            for right in range(total):
                exponent = self.norms[left] + self.norms[right] - 2 * local[left][right]
                if exponent < 0:
                    exponent = 0.0
                kernel[left][right] = 0.75 * prior[left][right] + 0.25 * math.exp(-exponent)
        self.center = [sum(kernel[row][column] * self.mass[column] for column in range(total))
                       for row in range(total)]
        self.grand = _dot(self.center, self.mass)
        root = [math.sqrt(weight) for weight in weights]
        gram = [[0.0] * total for _ in range(total)]
        for row in range(total):
            for column in range(total):
                gram[row][column] = ((kernel[row][column] - self.center[row] - self.center[column]
                                      + self.grand) * root[row] * root[column])
        trace = sum(gram[index][index] for index in range(total))
        diagonal = 0.1 * trace / total
        for index in range(total):
            gram[index][index] += diagonal
        rhs = [[0.0] * classes for _ in range(total)]
        for row_index, class_index in enumerate(class_of_row):
            rhs[row_index][class_index] = root[row_index]
        solution = _solve(gram, rhs)
        if solution is None:
            self.coef = [[0.0] * classes for _ in range(total)]
        else:
            self.coef = [[root[row] * solution[row][cls] for cls in range(classes)]
                         for row in range(total)]

    def predict(self, query):
        total = len(self.mass)
        prior = [0.0] * total
        local = [0.0] * total
        norm_total = 0.0
        for block, values in zip(self.blocks, query):
            center, scale, pooled, weight, radial = block
            group = values[0]
            slots = len(group)
            dim = len(group[0])
            accumulated = [0.0] * dim
            for reply in group:
                z = [(reply[dimension] - center[dimension]) * scale[dimension]
                     for dimension in range(dim)]
                length = max(math.sqrt(_dot(z, z)), 1e-12)
                for dimension in range(dim):
                    accumulated[dimension] += z[dimension] / length
            inverse = 1.0 / slots
            x = [value * inverse for value in accumulated]
            if radial:
                norm_total += weight * _dot(x, x)
                target = local
            else:
                target = prior
            for row_index in range(total):
                target[row_index] += weight * _dot(pooled[row_index], x)
        kernel = [0.0] * total
        for index in range(total):
            exponent = self.norms[index] + norm_total - 2 * local[index]
            if exponent < 0:
                exponent = 0.0
            kernel[index] = 0.75 * prior[index] + 0.25 * math.exp(-exponent)
        center_dot = _dot(kernel, self.mass)
        vector = [kernel[index] - self.center[index] - center_dot + self.grand
                  for index in range(total)]
        classes = len(self.coef[0])
        return [sum(vector[index] * self.coef[index][cls] for index in range(total))
                for cls in range(classes)]


REFERENCE_CACHE_SIZE = 8
FIT_CACHE_SIZE = 4


class Shortlist:
    def __init__(self, references, transitions):
        self.references = references
        self.transitions = transitions
        self._cached = OrderedDict()
        self._fits = OrderedDict()

    def _reference_features(self, index):
        if index in self._cached:
            self._cached.move_to_end(index)
            return self._cached[index]
        words = self.references[index]
        if not len(words):
            raise ValueError("Invalid shortlist reference groups.")
        features = _grouped_features(_unpack(words), self.transitions)
        self._cached[index] = features
        while len(self._cached) > REFERENCE_CACHE_SIZE:
            self._cached.popitem(last=False)
        return features

    def _fit(self, top):
        if not 2 <= len(top) <= 4 or any(not len(self.references[index]) for index in top):
            raise ValueError("Invalid shortlist reference groups.")
        if sum(self.references[index][0] for index in top) > 1024:
            raise ValueError("Too many shortlist reference groups.")
        if top in self._fits:
            self._fits.move_to_end(top)
            return self._fits[top]
        candidates = [self._reference_features(index) for index in top]
        fitted = _Fit(candidates, self.transitions)
        self._fits[top] = fitted
        while len(self._fits) > FIT_CACHE_SIZE:
            self._fits.popitem(last=False)
        return fitted

    def adjust(self, scores, rows, positions):
        top = tuple(sorted(range(len(scores)), key=lambda index: -scores[index])[:4])
        fitted = self._fit(top)
        predicted = fitted.predict(_grouped_features(rows, self.transitions, positions))
        for position, index in enumerate(top):
            scores[index] += predicted[position]


# --- анализ и калибровка (analyzeSharedOutputs + SDK preprocessing) ---

INVALID_OUTPUTS = ("Each input round must contain one to three outputs with text and a positive integer "
                   "expected_count.")
SCORING_FAILED = "Scoring failed. Check that the reference bank and detector files are valid."


class NativeError(Exception):
    """Ошибка входных данных, совместимости или скоринга альтернативного backend'а."""


def _evidence(label, reason, method):
    return {"insufficient": True, "label": label, "reason": reason, "threshold": None, "method": method}


def _nearby_pair_share(reply):
    n = len(reply)
    close = 0
    total = 0
    for lag in (1, 2, 3):
        for index in range(n - lag):
            if abs(reply[index + lag] - reply[index]) <= 20:
                close += 1
        total += n - lag
    return close / total if total else 0.0


def _sequence_shape(replies, rerank):
    autocorrelations = []
    small_steps = []
    for reply in replies:
        n = len(reply)
        mean = sum(reply) / n
        centered = [value - mean for value in reply]
        variance = sum(value * value for value in centered) / n
        if variance:
            autocorrelations.append(
                sum(centered[index + 1] * centered[index] for index in range(n - 1)) / (n - 1) / variance)
        else:
            autocorrelations.append(1.0)
        small_steps.append(sum(1 for index in range(n - 1)
                               if abs(reply[index + 1] - reply[index]) <= 20) / (n - 1))
    autocorrelation = _median(autocorrelations)
    small_step_share = _median(small_steps)
    nearby = _median([_nearby_pair_share(reply) for reply in replies])
    limit = NEARBY_PAIR_LIMIT_RERANK if rerank else NEARBY_PAIR_LIMIT
    return {
        "autocorrelation": autocorrelation,
        "small_step_share": small_step_share,
        "model_like": (autocorrelation <= AUTOCORRELATION_LIMIT
                       or small_step_share <= SMALL_STEP_LIMIT or nearby <= limit),
    }


def _valid_output(item):
    if not isinstance(item, dict) or not isinstance(item.get("text"), str):
        return False
    expected = item.get("expected_count")
    return (isinstance(expected, int) and not isinstance(expected, bool)
            and 0 < expected <= MAX_SAFE_INTEGER)


class Scorer:
    def __init__(self, bank, detector):
        self.ranker = _Ranker(detector)
        self.models = [(model.get("id"), model.get("display_name"), model.get("family"),
                        model.get("family_name")) for model in bank["models"]]
        self.base_sha256 = detector["base_sha256"]
        calibration = detector.get("calibration")
        self.calibration = None if self.ranker.tau is None else {
            "method": calibration["method"],
            "run": calibration.get("calibration_run"),
            "tau": self.ranker.tau,
            "sha256": detector.get("calibration_sha256"),
        }

    def _results(self, ranking, probabilities):
        order = sorted(range(len(ranking)), key=lambda index: -ranking[index])
        results = []
        for index in order:
            model, display_name, family, family_name = self.models[index]
            results.append({
                "model": model, "display_name": display_name, "family": family,
                "family_name": family_name, "score": ranking[index],
                "probability": None if probabilities is None else probabilities[index],
            })
        return results, order[0]

    def score(self, outputs, strict):
        parsed = [parse_numbers(output["text"]) for output in outputs]
        diagnostics = []
        for index, (output, numbers) in enumerate(zip(outputs, parsed)):
            minimum = minimum_numbers(output["expected_count"] or 0)
            diagnostics.append({
                "index": index, "parsed_numbers": len(numbers), "minimum_numbers": minimum,
                "accepted": len(numbers) >= minimum,
                "raw_out_of_range_count": raw_out_of_range_count(output["text"]),
            })
        scored = [numbers[:output["expected_count"] or None]
                  for numbers, output in zip(parsed, outputs)]
        accepted = [numbers for numbers, diagnostic in zip(scored, diagnostics) if diagnostic["accepted"]]
        used = len(accepted)
        sequence = (_sequence_shape(accepted, self.ranker.shortlist is not None) if used else None)
        analysis = {
            "decision": "scored", "prediction": "", "prediction_name": "",
            "family_prediction": "", "family_prediction_name": "", "results": [],
            "ranking_score": None, "probability": None, "probability_status": "unavailable",
            "probability_scope": None, "calibration": None, "used_outputs": used,
            "diagnostics": diagnostics, "sequence": sequence, "method": "shared-detector-v2",
            "model_version": {"base_sha256": self.base_sha256},
        }
        not_model = {"decision": "not_model", "prediction_name": "Not a model reply", "evidence": _evidence(
            "Not like a language model reply",
            "Consecutive numbers change differently from the language-model replies in the reference bank. "
            "Program-generated, sorted or shuffled numbers often do this. No ranking was produced.",
            "sequence-shape")}
        if not strict and 0 < used < 3 and len(outputs) <= 3:
            if not sequence["model_like"]:
                return {**analysis, **not_model}
            ranking = self.ranker.rank(accepted)
            results, first = self._results(ranking, None)
            model, display_name, family, family_name = self.models[first]
            return {**analysis, "method": "shared-ranker-partial-v1", "decision": "partial",
                    "prediction": results[0]["model"], "prediction_name": results[0]["display_name"],
                    "family_prediction": family, "family_prediction_name": family_name,
                    "results": results, "ranking_score": ranking[first],
                    "evidence": _evidence(
                        "Partial sample ranking",
                        f"Ranked {used} valid sample{'' if used == 1 else 's'}. "
                        "Confidence requires three valid samples.",
                        "partial-sample-ranking")}
        if len(outputs) != 3 or used != 3:
            return {**analysis, "decision": "unscorable", "prediction_name": "Not scored",
                    "evidence": _evidence(
                        "Not enough valid samples",
                        f"Received {used}/3 valid samples. Three valid samples are required.",
                        "complete-three-answers")}
        if not sequence["model_like"]:
            return {**analysis, **not_model}
        scores = self.ranker.rank(scored)
        calibrated_scores = self.ranker.calibrate(scores)
        ranking = list(scores)
        probabilities = None if calibrated_scores is None else list(calibrated_scores)
        results, first = self._results(ranking, probabilities)
        model, display_name, family, family_name = self.models[first]
        calibrated = probabilities is not None
        return {
            **analysis, "prediction": results[0]["model"], "prediction_name": results[0]["display_name"],
            "family_prediction": family, "family_prediction_name": family_name, "results": results,
            "ranking_score": ranking[first], "probability": results[0]["probability"],
            "probability_status": "reference_calibrated" if calibrated else "unavailable",
            "probability_scope": "reference-closed-set" if calibrated else None,
            "calibration": dict(self.calibration) if calibrated else None,
            "evidence": _evidence(
                "Calibrated ranking",
                "Confidence is a closed-set probability within the reference bank.",
                "reference-calibrated-ranking") if calibrated else _evidence(
                "Uncalibrated ranking",
                "The confidence calibration does not match this detector. Confidence is unavailable.",
                "uncalibrated-ranking"),
        }

    def analyze(self, outputs, strict=False):
        if (not isinstance(outputs, (list, tuple)) or not 1 <= len(outputs) <= 3
                or not all(_valid_output(item) for item in outputs)):
            raise NativeError(INVALID_OUTPUTS)
        prepared = []
        for item in outputs:
            text, expected = item["text"], item["expected_count"]
            numbers = parse_numbers(text)
            if not strict and len(numbers) > expected:
                text = ", ".join(map(str, numbers[:expected]))
            if len(numbers) < minimum_numbers(expected):
                text = ""
            prepared.append({"text": text, "expected_count": expected})
        try:
            return self.score(prepared, strict)
        except Exception:
            raise NativeError(SCORING_FAILED) from None


def _supports(bank, detector):
    models = bank.get("models") if isinstance(bank, dict) else None
    if not isinstance(models, list) or not isinstance(detector, dict):
        return False
    ids, counts = detector.get("model_ids"), detector.get("response_counts")
    if (detector.get("schema") != SCHEMA or bank.get("built_at") != detector.get("bank_built_at")
            or not isinstance(ids, list) or not isinstance(counts, (list, tuple, array))
            or len(models) != len(ids) or len(counts) < len(ids)):
        return False
    for model, model_id, count in zip(models, ids, counts):
        response_count = model.get("response_count") if isinstance(model, dict) else None
        if (not isinstance(model, dict) or model.get("id") != model_id
                or isinstance(response_count, bool) or response_count != count):
            return False
    return True


class NativeDetector:
    """Загруженный детектор Dubias с тем же входным контрактом, что upstream Detector."""

    def __init__(self, bank, detector, commit=None):
        self._built_at = bank["built_at"]
        self.bank = bank
        self.detector = detector
        self.commit = dubias.COMMIT if commit is None else commit
        self.model_ids = list(detector["model_ids"])
        self.scorer = Scorer(bank, detector)

    @property
    def built_at(self):
        return self._built_at

    def analyze(self, outputs, strict=False):
        return self.scorer.analyze(outputs, strict)

    def score(self, outputs, strict=False):
        return self.scorer.score(outputs, strict)


def load(repo, revision=None):
    """Загрузить и проверить закреплённый детектор и банк из локального bare-репозитория."""
    commit, hashes = _revision(revision)
    bank = json.loads(read_blob(repo, "data/unified_bank.json", revision))
    detector = decode_detector(read_blob(repo, "data/shared_detector.bin", revision))
    if not _supports(bank, detector):
        raise NativeError("The reference bank does not match its detector.")
    reference = hashes["data/unified_reference.jsonl"]
    if (bank.get("reference_sha256") != reference
            or detector.get("source_reference_sha256") != reference):
        raise NativeError("Reference data does not match the pinned reference bank.")
    return NativeDetector(bank, detector, commit)


def conformance_cases(repo, revision=None):
    return json.loads(read_blob(repo, "sdk/conformance/analyze.json", revision))["cases"]
