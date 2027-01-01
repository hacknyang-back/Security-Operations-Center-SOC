"""답은 서버에서만 채점한다. 해설이 열린 시도는 다시 제출할 수 없다."""
import random

from . import course


def calculation(unit, a, b):
    if unit == 3:
        return a, 'archives'
    if unit == 6:
        return b, '4720'
    if unit == 10:
        return 4*b+a, f'4 × {b} + {a}'
    if unit == 11:
        return b+9, f'{b} + 9'
    if unit == 13:
        return 5-b, f'5 − {b}'
    if unit == 21:
        return (a+b)/2, f'({a} + {b}) / 2'
    if unit == 24:
        return 180-a-b, f'180 − {a} − {b}'
    return a-b, f'{a} − {b}'


def exam(unit, attempt, en):
    bank = course(en)
    u = bank[unit-1]
    scene, fact, step, evidence, principle = u['cases'][attempt % 2]
    other, alternate, wrong, indirect, misplaced = u['cases'][1-attempt % 2]
    # 매 시도마다 판단 조건과 계산 자료를 바꾼다. 난수는 한 시도의 보기 위치만 정한다.
    rng = random.Random(71*unit + attempt)
    a, b = 10 + (unit*7 + attempt*5) % 6, 1 + (unit+attempt) % 4
    if unit in (14, 21, 24):
        a += 24
    answer, formula = calculation(unit, a, b)
    questions = []

    def choice(ko, english, yes, no, why):
        options = [yes, no]
        rng.shuffle(options)
        questions.append(dict(prompt=english if en else ko, options=options, key=str(options.index(yes)), why=why))

    choice('관측 자료로 내릴 수 있는 결론은?', 'Which conclusion is supported?', fact, alternate,
           f'{scene} → {fact}. ' + (f'The other verdict applies to {other}.' if en else f'다른 판단은 다음 조건에 해당한다. {other}'))
    choice('이 조건에서 다음 확인은?', 'What is the next check?', step, wrong, f'{fact} → {step}')
    choice('두 조건을 구별하는 직접 근거는?', 'Which evidence distinguishes this condition?',
           evidence, indirect, f"{u['field']} → {evidence} → {fact}")
    choice('이번 조건에 맞는 인계 원칙은?', 'Which handover principle fits this observation?',
           principle, misplaced, f"{evidence} → {principle}. " +
           ('Risk of misjudgment: ' if en else '오판의 영향 · ') + u['harm'])
    questions.append(dict(prompt=u['calc'].format(a=a, b=b), options=[], key=f'{answer:g}', why=f'{formula} = {answer:g}'))
    return scene, questions


def grade(questions, answers):
    if not isinstance(answers, list) or len(answers) != 5 or not all(isinstance(s, str) and 0 < len(s) <= 12 for s in answers):
        raise ValueError
    if any(s not in ('0','1') for s in answers[:4]):
        raise ValueError
    return [i for i, (q, ans) in enumerate(zip(questions, answers))
            if (q['key'] != ans if q['options'] else float(q['key']) != float(ans))]


def summary(state):
    done = {int(k) for k, v in state['units'].items() if v['passed']}
    parts = [set(range(i, i+4)) <= done for i in range(1, 25, 4)]
    review = sorted(int(k) for k,v in state['units'].items() if v['phase']=='review')
    level = 1 + sum(parts) + int(all(parts) and state['project'])
    return dict(done=done, parts=parts, level=level, review=review,
                next=next(iter(review), next((n for n in range(1,25) if n not in done), 0)))
