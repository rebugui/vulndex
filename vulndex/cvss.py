"""CVSS base scores from vectors.

Version 2 and 3 formulas are implemented here. Version 4 needs the official lookup table, so its
score is taken from the source or from the optional ``cvss`` package and is otherwise unknown.
"""

import math
from typing import Optional

LEVELS = ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')


def label(score: Optional[float]) -> str:
    if score is None:
        return 'UNKNOWN'
    if score >= 9.0:
        return 'CRITICAL'
    if score >= 7.0:
        return 'HIGH'
    if score >= 4.0:
        return 'MEDIUM'
    return 'LOW' if score > 0 else 'NONE'


def system(vector: str) -> str:
    if vector.startswith('CVSS:4'):
        return 'CVSS_V4'
    return 'CVSS_V3' if vector.startswith('CVSS:3') else 'CVSS_V2'


def score(vector: Optional[str]) -> Optional[float]:
    if not vector:
        return None
    try:
        kind = system(vector)
        metrics = dict(part.split(':', 1) for part in vector.strip('()').split('/') if not part.startswith('CVSS'))
        if kind == 'CVSS_V3':
            return _version3(metrics, vector.startswith('CVSS:3.1'))
        if kind == 'CVSS_V2':
            return _version2(metrics)
        from cvss import CVSS4  # optional

        return float(CVSS4(vector).base_score)
    except Exception:  # malformed vector or missing optional package: the score is unknown, not zero
        return None


def _version3(m, is_31: bool) -> float:
    changed = m['S'] == 'C'
    attack = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2}[m['AV']]
    complexity = {'L': 0.77, 'H': 0.44}[m['AC']]
    privileges = {'N': 0.85, 'L': 0.68 if changed else 0.62, 'H': 0.5 if changed else 0.27}[m['PR']]
    interaction = {'N': 0.85, 'R': 0.62}[m['UI']]
    weight = {'H': 0.56, 'L': 0.22, 'N': 0.0}
    base = 1 - (1 - weight[m['C']]) * (1 - weight[m['I']]) * (1 - weight[m['A']])
    impact = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15 if changed else 6.42 * base
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * attack * complexity * privileges * interaction
    total = min(1.08 * total if changed else total, 10.0)
    if is_31:  # integer arithmetic from appendix A of the 3.1 specification
        scaled = round(total * 100000)
        return scaled / 100000.0 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10.0
    return math.ceil(round(total * 10, 8)) / 10.0


def _version2(m) -> float:
    weight = {'N': 0.0, 'P': 0.275, 'C': 0.66}
    impact = 10.41 * (1 - (1 - weight[m['C']]) * (1 - weight[m['I']]) * (1 - weight[m['A']]))
    exploitability = (
        20
        * {'L': 0.395, 'A': 0.646, 'N': 1.0}[m['AV']]
        * {'H': 0.35, 'M': 0.61, 'L': 0.71}[m['AC']]
        * {'M': 0.45, 'S': 0.56, 'N': 0.704}[m['Au']]
    )
    return round((0.6 * impact + 0.4 * exploitability - 1.5) * (0 if impact == 0 else 1.176), 1)
