"""Metrics for labelled, disjoint holdouts. No fitting or threshold selection here."""
from collections import Counter, defaultdict


def ratio(a, b):
    return a / b if b else None


def summary(cases):
    n = len(cases)
    top1 = top3 = correct = accepted = false_accepts = 0
    matrix = defaultdict(Counter)
    for case in cases:
        truth, ranking = case["truth"], case["ranking"]
        guess = case["decision"]
        if not truth or len(set(ranking)) != len(ranking) or (
                guess is not None and guess not in ranking) or case["excluded"] == truth:
            raise ValueError("Invalid benchmark case")
        top1 += truth in ranking[:1]
        top3 += truth in ranking[:3]
        accepted += guess is not None
        correct += guess == truth
        false_accepts += case["excluded"] is not None
        matrix[truth][guess or "<unknown>"] += 1
    # Micro precision/recall for exact attribution. Open-set detection is binary.
    return dict(n=n, top1=ratio(top1, n), top3=ratio(top3, n), accepted=accepted,
                correct=correct, precision=ratio(correct, accepted), recall=ratio(correct, n),
                fpr=ratio(false_accepts, n), fnr=ratio(n - accepted, n),
                abstention=ratio(n - accepted, n), excluded_accuracy=ratio(n - false_accepts, n),
                excluded_false_accepts=false_accepts, confusion_matrix=dict(matrix))


def evaluate(cases):
    cases = list(cases)
    groups = defaultdict(list)
    for case in cases:
        groups[case["params"]].append(case)
    result = summary(cases)
    result["by_parameters"] = {}
    for params, items in groups.items():
        stats = summary(items)
        del stats["confusion_matrix"]
        result["by_parameters"][params] = stats
    return result
