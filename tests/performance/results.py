from decimal import Decimal
from statistics import median

NOISE = dict(idle=.58533, direct=1.59506, many=1.14583, mixed=2.96385, split=.50456, full=1.07096)


def compare(case, rows):
    a, b, c = [{k: Decimal(str(v)) for k, v in row.items()} for row in rows]
    base = (a, c)
    differences = [x['cpu'] - b['cpu'] for x in base]
    gains = [100 * d / x['cpu'] for x,d in zip(base, differences) if x['cpu'] > 0]
    noise = Decimal(str(NOISE[case]))
    verdict = 'pass'
    if case in ('many', 'mixed'):
        if len(gains) != 2 or min(gains) < 10:
            verdict = 'fail'
        elif min(differences) <= noise:
            verdict = 'uncertain'
    elif min(differences) < -noise:
        verdict = 'fail'
    issues = set()
    if case != 'idle':
        for x in base:
            for k in ('txMbps', 'rxMbps', 'txPPS', 'rxPPS'):
                if not x[k] or 100 * abs(b[k] - x[k]) > 2 * x[k]:
                    issues.add(k)
            for loss, total in [('udpLost','udpSent'), ('tcpRetrans','tcpSent')]:
                if not x[total] or not b[total] or (
                        b[loss]/b[total] - x[loss]/x[total] > Decimal('.001')):
                    issues.add(loss)
        for k in ('p95','p99'):
            if median(b[k] - x[k] - max(1, x[k]/20) for x in base) > 0:
                issues.add(k)
    return dict(deltaPP=list(map(float,differences)), gainPercent=list(map(float,gains)),
                minimumPP=float(min(differences)), minimumPercent=float(min(gains)) if len(gains)==2 else None,
                cpu=verdict, quality=sorted(issues))


def evaluate(state):
    cfg = state['config']
    report = {}
    complete = True
    for case in cfg['cases']:
        rows = [state['samples'].get(f'{case}-{label}{i}') for i,label in enumerate(cfg['mode'].upper(),1)]
        if not all(rows):
            complete = False
            report[case] = 'incomplete'
        elif cfg['mode'] == 'aaa':
            values = [x['cpu'] for x in rows]
            report[case] = dict(cpu=values, median=median(values), rangePP=round(max(values)-min(values),5))
        else:
            report[case] = compare(case, rows)
    standard = (cfg['seconds'],cfg['warm'],cfg['rate']) == (120,30,2000)
    verdict = 'control'
    if cfg['mode'] == 'aba' and complete:
        verdict = 'pass'
        if any(x['quality'] or x['cpu']=='uncertain' for x in report.values()):
            verdict = 'review'
        if any(x['cpu']=='fail' for x in report.values()):
            verdict = 'fail'
    if cfg['transport'] != '3.0' or not standard or set(cfg['cases']) != set(NOISE):
        verdict = 'partial'
    return dict(verdict=verdict if complete else 'incomplete', cases=report,
                invalid=len(state['rejects']), errors=len(state['errors']))
