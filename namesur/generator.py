"""Logika generowania permutacji adresów e-mail, rankingu i deduplikacji."""

from __future__ import annotations

from namesur.domains import domain_priority, resolve_domains
from namesur.models import (
    DepthLevel,
    EmailResult,
    GenerationInput,
    GenerationResult,
    LocalCandidate,
    TokenVariant,
)
from namesur.normalize import (
    expand_keyword_tokens,
    expand_name_tokens,
    expand_numbers,
    expand_usernames,
    is_common_username,
)
from namesur.providers import canonical_local_part, is_valid_local_part

SEPARATORS: tuple[str, ...] = ("", ".", "_", "-")
_SEP_PENALTY: dict[str, int] = {".": 0, "": 4, "_": 18, "-": 22}
_NUM_SEP_PENALTY: dict[str, int] = {"": 8, ".": 10, "_": 14, "-": 16}

_MAX_EXACT_COUNT_RAW = 100_000


def _join(parts: tuple[str, ...], sep: str) -> str:
    return sep.join(part for part in parts if part)


def _clamp_score(score: int) -> int:
    return max(1, score)


def _register_candidate(
    pool: dict[str, LocalCandidate],
    local_part: str,
    pattern: str,
    score: int,
) -> int:
    """Dodaje kandydata do puli, zachowując najwyżej punktowany wzorzec.

    Zwraca 1 (liczba wygenerowanych surowych prób), aby zliczać statystyki.
    """
    if not local_part:
        return 0
    clamped = _clamp_score(score)
    existing = pool.get(local_part)
    if existing is None or clamped > existing.score:
        pool[local_part] = LocalCandidate(
            local_part=local_part,
            pattern=pattern,
            score=clamped,
        )
    return 1


def _add_basic_pair_patterns(
    pool: dict[str, LocalCandidate],
    first: TokenVariant,
    last: TokenVariant,
) -> int:
    """Dodaje najpopularniejsze wzorce dla pary (imię, nazwisko)."""
    raw_count = 0
    penalty = (first.priority + last.priority) * 4
    f_init = first.initials[0]
    l_init = last.initials[0]

    templates: tuple[tuple[str, str, int], ...] = (
        (f"{first.value}.{last.value}", "first.last", 100),
        (f"{first.value}{last.value}", "firstlast", 96),
        (f"{f_init}.{last.value}", "f.last", 90),
        (f"{f_init}{last.value}", "flast", 88),
        (f"{last.value}.{first.value}", "last.first", 85),
        (f"{first.value}_{last.value}", "first_last", 82),
        (f"{first.value}-{last.value}", "first-last", 78),
        (f"{first.value}.{l_init}", "first.l", 76),
    )

    for local_part, pattern, base_score in templates:
        raw_count += _register_candidate(pool, local_part, pattern, base_score - penalty)
    return raw_count


def _add_standard_pair_patterns(
    pool: dict[str, LocalCandidate],
    first: TokenVariant,
    last: TokenVariant,
    numbers: list[TokenVariant],
) -> int:
    """Dodaje pełny zestaw wzorców standardowych oraz sufiksy liczbowe."""
    raw_count = 0
    penalty = (first.priority + last.priority) * 4
    f_init = first.initials[0]
    l_init = last.initials[0]

    # Podstawowe pary z wszystkimi separatorami
    for sep in SEPARATORS:
        sep_pen = _SEP_PENALTY[sep]
        sep_label = sep if sep else ""
        raw_count += _register_candidate(
            pool,
            _join((first.value, last.value), sep),
            f"first{sep_label}last",
            100 - sep_pen - penalty,
        )
        raw_count += _register_candidate(
            pool,
            _join((last.value, first.value), sep),
            f"last{sep_label}first",
            85 - sep_pen - penalty,
        )
        raw_count += _register_candidate(
            pool,
            _join((f_init, last.value), sep),
            f"f{sep_label}last",
            90 - sep_pen - penalty,
        )
        raw_count += _register_candidate(
            pool,
            _join((first.value, l_init), sep),
            f"first{sep_label}l",
            76 - sep_pen - penalty,
        )
        raw_count += _register_candidate(
            pool,
            _join((last.value, f_init), sep),
            f"last{sep_label}f",
            52 - sep_pen - penalty,
        )
        raw_count += _register_candidate(
            pool,
            _join((l_init, first.value), sep),
            f"l{sep_label}first",
            44 - sep_pen - penalty,
        )

    # Sufiksy liczbowe dla najpopularniejszych kombinacji
    if not numbers:
        return raw_count

    for num in numbers:
        num_pen = num.priority * 3
        for sep in SEPARATORS:
            base = _join((first.value, last.value), sep)
            sep_label = sep if sep else ""
            base_score = 100 - _SEP_PENALTY[sep] - penalty - num_pen
            raw_count += _register_candidate(
                pool,
                f"{base}{num.value}",
                f"first{sep_label}last{{num}}",
                base_score - 8,
            )
            if sep:
                raw_count += _register_candidate(
                    pool,
                    f"{base}{sep}{num.value}",
                    f"first{sep_label}last{sep_label}{{num}}",
                    base_score - _NUM_SEP_PENALTY[sep],
                )
            else:
                for nsep in (".", "_", "-"):
                    raw_count += _register_candidate(
                        pool,
                        f"{base}{nsep}{num.value}",
                        f"firstlast{nsep}{{num}}",
                        base_score - _NUM_SEP_PENALTY[nsep],
                    )

        # Liczby z f.last / flast / last.first / first.l
        for base, pattern, base_score in (
            (f"{f_init}.{last.value}", "f.last", 90),
            (f"{f_init}{last.value}", "flast", 88),
            (f"{last.value}.{first.value}", "last.first", 85),
            (f"{last.value}{first.value}", "lastfirst", 83),
            (f"{first.value}.{l_init}", "first.l", 76),
            (f"{first.value}{l_init}", "firstl", 74),
        ):
            raw_count += _register_candidate(
                pool,
                f"{base}{num.value}",
                f"{pattern}{{num}}",
                base_score - penalty - num_pen - 8,
            )
            raw_count += _register_candidate(
                pool,
                f"{base}.{num.value}",
                f"{pattern}.{{num}}",
                base_score - penalty - num_pen - 11,
            )

    return raw_count


def _add_single_token_patterns(
    pool: dict[str, LocalCandidate],
    token: TokenVariant,
    label: str,
    numbers: list[TokenVariant],
    base_score: int,
    include_numbers: bool,
) -> int:
    """Dodaje pojedynczy token (np. samo imię, samo nazwisko, słowo kluczowe) i opcjonalnie liczby."""
    raw_count = 0
    penalty = token.priority * 4
    raw_count += _register_candidate(pool, token.value, label, base_score - penalty)

    if not include_numbers or not numbers:
        return raw_count

    for num in numbers:
        num_pen = num.priority * 3
        for sep in SEPARATORS:
            sep_label = sep if sep else ""
            raw_count += _register_candidate(
                pool,
                _join((token.value, num.value), sep),
                f"{label}{sep_label}{{num}}",
                base_score - _NUM_SEP_PENALTY[sep] - penalty - num_pen,
            )
    return raw_count


def _add_deep_pair_patterns(
    pool: dict[str, LocalCandidate],
    first: TokenVariant,
    last: TokenVariant,
    numbers: list[TokenVariant],
) -> int:
    """Dodaje wzorce głębokie dla pary (imię, nazwisko): prefiksy, infiksy i inicjały."""
    raw_count = 0
    penalty = (first.priority + last.priority) * 4
    f_init = first.initials[0]
    l_init = last.initials[0]

    # Proste skróty (inicjały)
    initials_variants: list[tuple[str, str, int]] = [
        (first.initials + last.initials, "initials", 38),
        (f"{f_init}.{l_init}", "f.l", 34),
        (f"{f_init}_{l_init}", "f_l", 28),
        (f"{f_init}-{l_init}", "f-l", 24),
        (f"{l_init}{f_init}", "lf", 22),
    ]
    for local_part, pattern, base_score in initials_variants:
        if len(local_part) >= 2:
            raw_count += _register_candidate(
                pool, local_part, pattern, base_score - penalty
            )

    for num in numbers:
        num_pen = num.priority * 3
        # Prefiksy liczbowe: 05jankowalski, 05.jan.kowalski, 05j.kowalski
        for sep in SEPARATORS:
            sep_label = sep if sep else ""
            raw_count += _register_candidate(
                pool,
                _join((num.value, _join((first.value, last.value), sep)), sep),
                f"{{num}}{sep_label}first{sep_label}last",
                70 - _SEP_PENALTY[sep] - penalty - num_pen,
            )
            raw_count += _register_candidate(
                pool,
                _join((num.value, _join((last.value, first.value), sep)), sep),
                f"{{num}}{sep_label}last{sep_label}first",
                62 - _SEP_PENALTY[sep] - penalty - num_pen,
            )
            raw_count += _register_candidate(
                pool,
                _join((num.value, _join((f_init, last.value), sep)), sep),
                f"{{num}}{sep_label}f{sep_label}last",
                58 - _SEP_PENALTY[sep] - penalty - num_pen,
            )

        # Liczba w środku (w tym odwrócona kolejność: nazwisko05imie)
        for sep in SEPARATORS:
            sep_label = sep if sep else ""
            raw_count += _register_candidate(
                pool,
                _join((last.value, num.value, first.value), sep),
                f"last{sep_label}{{num}}{sep_label}first",
                56 - _SEP_PENALTY[sep] - penalty - num_pen,
            )
            raw_count += _register_candidate(
                pool,
                _join((first.value, num.value, last.value), sep),
                f"first{sep_label}{{num}}{sep_label}last",
                60 - _SEP_PENALTY[sep] - penalty - num_pen,
            )

        # Prefiks bezpośrednio przed złączonym imięnazwisko
        raw_count += _register_candidate(
            pool,
            f"{num.value}{first.value}{last.value}",
            "{num}firstlast",
            68 - penalty - num_pen,
        )
        raw_count += _register_candidate(
            pool,
            f"{num.value}{last.value}{first.value}",
            "{num}lastfirst",
            60 - penalty - num_pen,
        )

        # Inicjały + liczba (np. jk05, j.k.05, 05jk)
        full_init = first.initials + last.initials
        raw_count += _register_candidate(
            pool, f"{full_init}{num.value}", "initials{num}", 36 - penalty - num_pen
        )
        raw_count += _register_candidate(
            pool, f"{full_init}.{num.value}", "initials.{num}", 32 - penalty - num_pen
        )
        raw_count += _register_candidate(
            pool, f"{num.value}{full_init}", "{num}initials", 26 - penalty - num_pen
        )

    return raw_count


def _add_deep_single_patterns(
    pool: dict[str, LocalCandidate],
    token: TokenVariant,
    label: str,
    numbers: list[TokenVariant],
    base_score: int,
) -> int:
    """Dodaje prefiksy liczbowe dla pojedynczego tokenu w trybie głębokim."""
    raw_count = 0
    penalty = token.priority * 4
    for num in numbers:
        num_pen = num.priority * 3
        for sep in SEPARATORS:
            sep_label = sep if sep else ""
            raw_count += _register_candidate(
                pool,
                _join((num.value, token.value), sep),
                f"{{num}}{sep_label}{label}",
                base_score - _NUM_SEP_PENALTY[sep] - penalty - num_pen - 10,
            )
    return raw_count


def _add_keyword_patterns(
    pool: dict[str, LocalCandidate],
    firsts: list[TokenVariant],
    lasts: list[TokenVariant],
    keywords: list[TokenVariant],
    numbers: list[TokenVariant],
) -> int:
    """Dodaje kombinacje ze słowami kluczowymi w trybie głębokim."""
    raw_count = 0

    for kw in keywords:
        raw_count += _add_single_token_patterns(
            pool, kw, "keyword", numbers, base_score=55, include_numbers=True
        )
        raw_count += _add_deep_single_patterns(pool, kw, "keyword", numbers, base_score=52)

        kw_pen = kw.priority * 4

        for first in firsts:
            pen = kw_pen + first.priority * 4
            f_init = first.initials[0]
            for sep in SEPARATORS:
                sep_label = sep if sep else ""
                raw_count += _register_candidate(
                    pool,
                    _join((first.value, kw.value), sep),
                    f"first{sep_label}keyword",
                    56 - _SEP_PENALTY[sep] - pen,
                )
                raw_count += _register_candidate(
                    pool,
                    _join((kw.value, first.value), sep),
                    f"keyword{sep_label}first",
                    50 - _SEP_PENALTY[sep] - pen,
                )
                raw_count += _register_candidate(
                    pool,
                    _join((f_init, kw.value), sep),
                    f"f{sep_label}keyword",
                    42 - _SEP_PENALTY[sep] - pen,
                )
                raw_count += _register_candidate(
                    pool,
                    _join((kw.value, f_init), sep),
                    f"keyword{sep_label}f",
                    36 - _SEP_PENALTY[sep] - pen,
                )
            for num in numbers:
                num_pen = num.priority * 3
                raw_count += _register_candidate(
                    pool,
                    f"{first.value}{kw.value}{num.value}",
                    "firstkeyword{num}",
                    40 - pen - num_pen,
                )
                raw_count += _register_candidate(
                    pool,
                    f"{first.value}.{kw.value}{num.value}",
                    "first.keyword{num}",
                    38 - pen - num_pen,
                )
                raw_count += _register_candidate(
                    pool,
                    f"{kw.value}{first.value}{num.value}",
                    "keywordfirst{num}",
                    34 - pen - num_pen,
                )

        for last in lasts:
            pen = kw_pen + last.priority * 4
            for sep in SEPARATORS:
                sep_label = sep if sep else ""
                raw_count += _register_candidate(
                    pool,
                    _join((last.value, kw.value), sep),
                    f"last{sep_label}keyword",
                    52 - _SEP_PENALTY[sep] - pen,
                )
                raw_count += _register_candidate(
                    pool,
                    _join((kw.value, last.value), sep),
                    f"keyword{sep_label}last",
                    46 - _SEP_PENALTY[sep] - pen,
                )
            for num in numbers:
                num_pen = num.priority * 3
                raw_count += _register_candidate(
                    pool,
                    f"{last.value}{kw.value}{num.value}",
                    "lastkeyword{num}",
                    36 - pen - num_pen,
                )

        for first in firsts:
            for last in lasts:
                pen = kw_pen + (first.priority + last.priority) * 4
                for sep in ("", "."):
                    sep_label = sep if sep else ""
                    raw_count += _register_candidate(
                        pool,
                        _join((first.value, last.value, kw.value), sep),
                        f"first{sep_label}last{sep_label}keyword",
                        48 - _SEP_PENALTY[sep] - pen,
                    )
                    raw_count += _register_candidate(
                        pool,
                        _join((kw.value, first.value, last.value), sep),
                        f"keyword{sep_label}first{sep_label}last",
                        42 - _SEP_PENALTY[sep] - pen,
                    )
                init_pair = first.initials + last.initials
                raw_count += _register_candidate(
                    pool,
                    f"{init_pair}{kw.value}",
                    "initialskeyword",
                    32 - pen,
                )
                raw_count += _register_candidate(
                    pool,
                    f"{kw.value}{init_pair}",
                    "keywordinitials",
                    28 - pen,
                )

    return raw_count


def estimate_candidates(data: GenerationInput) -> int:
    """Szacuje górne ograniczenie liczby surowych kandydatów (przed filtrami)."""
    firsts = expand_name_tokens(data.first_names)
    lasts = expand_name_tokens(data.last_names)
    keywords = expand_keyword_tokens(data.keywords)
    numbers = expand_numbers(
        data.numbers,
        expand_years=data.expand_years,
        pivot_year=data.pivot_year,
    )
    domains = list(data.domains) if data.domains else resolve_domains("pl")

    n_f = len(firsts)
    n_l = len(lasts)
    n_k = len(keywords)
    n_n = len(numbers)
    n_d = max(1, len(domains))

    if data.depth == DepthLevel.BASIC:
        per_domain = (n_f * n_l * 8) if (n_f and n_l) else (n_f + n_l or n_k)
    elif data.depth == DepthLevel.STANDARD:
        per_domain = n_f * n_l * (24 + n_n * 24)
        per_domain += (n_f + n_l) * (1 + n_n * 4)
        if not n_f and not n_l:
            per_domain += n_k * (1 + n_n * 4)
    else:
        per_domain = n_f * n_l * (29 + n_n * 47)
        per_domain += (n_f + n_l) * (1 + n_n * 8)
        per_domain += n_k * (1 + n_n * 8)
        per_domain += n_k * n_f * (16 + n_n * 3)
        per_domain += n_k * n_l * (8 + n_n)
        per_domain += n_k * n_f * n_l * 6

    return max(0, per_domain * n_d)


def _build_local_candidates(
    firsts: list[TokenVariant],
    lasts: list[TokenVariant],
    keywords: list[TokenVariant],
    numbers: list[TokenVariant],
    depth: DepthLevel,
) -> tuple[list[LocalCandidate], int]:
    """Buduje zdeduplikowaną i posortowaną listę lokalnych części adresów."""
    pool: dict[str, LocalCandidate] = {}
    raw_count = 0

    has_names = bool(firsts or lasts)

    if depth == DepthLevel.BASIC:
        if firsts and lasts:
            for first in firsts:
                for last in lasts:
                    raw_count += _add_basic_pair_patterns(pool, first, last)
        elif firsts:
            for first in firsts:
                raw_count += _add_single_token_patterns(
                    pool, first, "first", numbers, base_score=100, include_numbers=False
                )
        elif lasts:
            for last in lasts:
                raw_count += _add_single_token_patterns(
                    pool, last, "last", numbers, base_score=100, include_numbers=False
                )
        else:
            for kw in keywords:
                raw_count += _add_single_token_patterns(
                    pool, kw, "keyword", numbers, base_score=100, include_numbers=False
                )

    elif depth == DepthLevel.STANDARD:
        for first in firsts:
            for last in lasts:
                raw_count += _add_standard_pair_patterns(pool, first, last, numbers)

        single_first_score = 70 if lasts else 100
        single_last_score = 68 if firsts else 100
        for first in firsts:
            raw_count += _add_single_token_patterns(
                pool,
                first,
                "first",
                numbers,
                base_score=single_first_score,
                include_numbers=True,
            )
        for last in lasts:
            raw_count += _add_single_token_patterns(
                pool,
                last,
                "last",
                numbers,
                base_score=single_last_score,
                include_numbers=True,
            )

        if not has_names:
            for kw in keywords:
                raw_count += _add_single_token_patterns(
                    pool, kw, "keyword", numbers, base_score=95, include_numbers=True
                )

    else:  # DepthLevel.DEEP
        for first in firsts:
            for last in lasts:
                raw_count += _add_standard_pair_patterns(pool, first, last, numbers)
                raw_count += _add_deep_pair_patterns(pool, first, last, numbers)

        single_first_score = 70 if lasts else 100
        single_last_score = 68 if firsts else 100
        for first in firsts:
            raw_count += _add_single_token_patterns(
                pool,
                first,
                "first",
                numbers,
                base_score=single_first_score,
                include_numbers=True,
            )
            raw_count += _add_deep_single_patterns(
                pool, first, "first", numbers, base_score=single_first_score
            )
        for last in lasts:
            raw_count += _add_single_token_patterns(
                pool,
                last,
                "last",
                numbers,
                base_score=single_last_score,
                include_numbers=True,
            )
            raw_count += _add_deep_single_patterns(
                pool, last, "last", numbers, base_score=single_last_score
            )

        if keywords:
            raw_count += _add_keyword_patterns(pool, firsts, lasts, keywords, numbers)

    ranked = sorted(pool.values(), key=lambda c: (-c.score, len(c.local_part), c.local_part))
    return ranked, raw_count


def generate_emails(data: GenerationInput) -> GenerationResult:
    """Generuje, filtruje, deduplikuje i rankuje permutacje adresów e-mail."""
    firsts = expand_name_tokens(data.first_names)
    lasts = expand_name_tokens(data.last_names)
    keywords = expand_keyword_tokens(data.keywords)
    usernames = expand_usernames(data.usernames)
    numbers = expand_numbers(
        data.numbers,
        expand_years=data.expand_years,
        pivot_year=data.pivot_year,
    )
    domains = resolve_domains(custom_domains=data.domains) if data.domains else resolve_domains("pl")

    if not firsts and not lasts and not keywords and not usernames:
        raise ValueError(
            "Podaj przynajmniej jedno imię, nazwisko, pseudonim, username (-u) lub słowo kluczowe."
        )

    estimated_raw = estimate_candidates(data) + len(usernames) * len(domains)
    has_name_or_kw = bool(firsts or lasts or keywords)
    if has_name_or_kw:
        local_candidates, raw_local_count = _build_local_candidates(
            firsts=firsts,
            lasts=lasts,
            keywords=keywords,
            numbers=numbers,
            depth=data.depth,
        )
    else:
        local_candidates, raw_local_count = [], 0

    # Bezpośrednie kandydatury username_direct (<username>@<domena>), bez eksplozji kombinatorycznej
    username_candidates: list[tuple[LocalCandidate, str]] = []
    for uname in usernames:
        if is_common_username(uname):
            u_score = 65
        elif len(uname) >= 6:
            u_score = 92
        else:
            u_score = 84
        username_candidates.append(
            (
                LocalCandidate(
                    local_part=uname,
                    pattern="username_direct",
                    score=u_score,
                ),
                uname,
            )
        )
        raw_local_count += 1

    total_raw = raw_local_count * len(domains)

    # Sortowanie domen wg priorytetu (zachowuje oryginalną kolejność dla równego priorytetu)
    ordered_domains = sorted(domains, key=lambda d: domain_priority(d))

    # Scalenie i sortowanie kandydatów: niepospolity username_direct ma najwyższy priorytet,
    # żeby nie wypadł poza limit przy dużych presetach (np. all / all_extended).
    combined: list[tuple[LocalCandidate, str, str | None]] = [
        (cand, "username_direct", src_u) for cand, src_u in username_candidates
    ] + [
        (cand, "generated", None) for cand in local_candidates
    ]
    combined.sort(
        key=lambda entry: (
            not (entry[1] == "username_direct" and entry[0].score >= 84),
            -entry[0].score,
            entry[1] != "username_direct",
            len(entry[0].local_part),
            entry[0].local_part,
        )
    )

    # Deduplikacja per domena z uwzględnieniem kanonizacji (np. kropki w Gmailu).
    results: list[EmailResult] = []
    seen_keys: set[tuple[str, str]] = set()
    limit = data.limit if data.limit and data.limit > 0 else 0
    truncated = False
    count_all_unique = total_raw <= _MAX_EXACT_COUNT_RAW or limit == 0
    total_valid_unique = 0

    for candidate, pattern_type, source_username in combined:
        for domain in ordered_domains:
            if not is_valid_local_part(
                candidate.local_part,
                domain,
                validate_providers=data.validate_providers,
            ):
                continue

            canon = canonical_local_part(
                candidate.local_part,
                domain,
                validate_providers=data.validate_providers,
            )
            key = (canon, domain)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            total_valid_unique += 1

            if limit and len(results) >= limit:
                truncated = True
                if not count_all_unique:
                    return GenerationResult(
                        emails=results,
                        total_raw=total_raw,
                        total_valid_unique=total_valid_unique,
                        estimated_raw=estimated_raw,
                        truncated=True,
                    )
                continue

            results.append(
                EmailResult(
                    email=f"{candidate.local_part}@{domain}",
                    local_part=candidate.local_part,
                    domain=domain,
                    pattern=candidate.pattern,
                    score=candidate.score,
                    pattern_type=pattern_type,
                    source_username=source_username,
                )
            )

    return GenerationResult(
        emails=results,
        total_raw=total_raw,
        total_valid_unique=total_valid_unique,
        estimated_raw=estimated_raw,
        truncated=truncated,
    )
