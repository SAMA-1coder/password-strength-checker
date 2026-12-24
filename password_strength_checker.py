"""Estimate how hard a password is to guess, and explain why."""

import argparse
import getpass
import math
import re
import sys
from pathlib import Path

COMMON_FILE = Path(__file__).with_name("common_passwords.txt")
MAX_LENGTH = 128
MIN_LENGTH = 8
GOOD_LENGTH = 15

# Runs of neighbouring characters that people like to type.
ROWS = ["abcdefghijklmnopqrstuvwxyz", "01234567890",
        "qwertyuiop", "asdfghjkl", "zxcvbnm"]
ROWS += [row[::-1] for row in ROWS]

# "1" can stand for "i" or "l", so both spellings are tried.
LEET_TABLES = [str.maketrans("@4310$57!", "aaeiossti"),
               str.maketrans("@4310$57!", "aaelossti")]

# Guess costs in bits: 10 bits means about 2 ** 10 = 1024 guesses.
COMMON_BITS = 10
AVOID_BITS = 3
YEAR_BITS = 7
DATE_BITS = 15
SEQUENCE_BITS = 5

LEVELS = [(28, "Very weak"), (40, "Weak"), (60, "Fair"), (80, "Strong"),
          (math.inf, "Very strong")]

# Guesses per second for two situations after a website leaks its passwords.
FAST_HASH = 10_000_000_000
SLOW_HASH = 10_000

ADVICE = {
    "common": "Contains a very common password or word",
    "avoid": "Contains one of the words you asked to avoid",
    "sequence": "Contains a sequence such as 1234, abcd or qwerty",
    "repeat": "Contains repeated characters or a repeated part",
    "year": "Contains something that looks like a year",
    "date": "Contains something that looks like a date",
}


def load_common(path=COMMON_FILE):
    lines = path.read_text(encoding="utf-8").splitlines()
    return {line.strip().lower() for line in lines if line.strip()}


def lower_same_length(text):
    """Lowercase text while keeping every character at the same position."""
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in text)


def pool_size(password):
    """Count how many different characters an attacker would have to try."""
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[ -/:-@\[-`{-~]", password):
        size += 33
    if re.search(r"[^ -~]", password):
        size += 100
    return size


def find_words(password, words, kind, base_bits):
    lowered = lower_same_length(password)
    spellings = {lowered} | {lowered.translate(table) for table in LEET_TABLES}
    lengths = sorted({len(word) for word in words})
    for start in range(len(password)):
        for length in lengths:
            end = start + length
            if end > len(password):
                break
            if any(text[start:end] in words for text in spellings):
                bits = base_bits
                # Capitals and swaps like "@" for "a" barely slow an attacker.
                bits += password[start:end] != lowered[start:end]
                bits += lowered[start:end] not in words
                yield start, end, kind, bits


def find_sequences(password):
    lowered = lower_same_length(password)
    for start in range(len(password)):
        end = start + 3
        while end <= len(password) and any(lowered[start:end] in row for row in ROWS):
            end += 1
        end -= 1
        if end - start >= 3:
            yield start, end, "sequence", SEQUENCE_BITS + math.log2(end - start)


def find_repeats(password, common, avoid):
    for match in re.finditer(r"(.)\1{2,}", password, re.DOTALL):
        bits = math.log2(pool_size(match[1])) + math.log2(len(match[0]))
        yield match.start(), match.end(), "repeat", bits
    for match in re.finditer(r"(.{2,}?)\1+", password, re.DOTALL):
        block_bits, _ = estimate(match[1], common, avoid)
        bits = block_bits + math.log2(len(match[0]) // len(match[1]))
        yield match.start(), match.end(), "repeat", bits


def find_dates(password):
    for match in re.finditer(r"(?=((?:19|20)[0-9]{2}))", password):
        yield match.start(1), match.end(1), "year", YEAR_BITS
    for match in re.finditer(
            r"[0-9]{1,2}([-/.])[0-9]{1,2}\1(?:[0-9]{4}|[0-9]{2})", password):
        yield match.start(), match.end(), "date", DATE_BITS


def estimate(password, common, avoid=frozenset()):
    """Return (bits, kinds of pattern found) for the easiest way to guess it.

    best[i] is the cheapest way to guess the first i characters: either guess
    one more character at random, or use a pattern that ends at position i.
    """
    if not password:
        return 0.0, []
    patterns = [
        *find_words(password, common, "common", COMMON_BITS),
        *find_words(password, avoid, "avoid", AVOID_BITS),
        *find_sequences(password),
        *find_repeats(password, common, avoid),
        *find_dates(password),
    ]
    char_bits = math.log2(pool_size(password))
    best = [(0.0, [])]
    for i in range(1, len(password) + 1):
        bits, kinds = best[i - 1]
        choices = [(bits + char_bits, kinds)]
        for start, end, kind, cost in patterns:
            if end == i:
                bits, kinds = best[start]
                choices.append((bits + cost, kinds + [kind]))
        best.append(min(choices, key=lambda choice: choice[0]))
    bits, kinds = best[-1]
    return bits, sorted(set(kinds))


def rate(bits, length):
    for limit, name in LEVELS:
        if bits < limit:
            break
    if length < MIN_LENGTH and name not in ("Very weak", "Weak"):
        return "Weak"
    return name


def readable_time(bits, guesses_per_second):
    """Describe the average time to find the password (half of all guesses)."""
    seconds = 2 ** bits / 2 / guesses_per_second
    if seconds < 1:
        return "less than a second"
    units = [("year", 365 * 86400), ("day", 86400), ("hour", 3600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            break
    count = int(seconds / size)
    if name == "year" and count >= 1000:
        return "more than 1,000 years"
    return f"about {count} {name}{'' if count == 1 else 's'}"


def check(password, common, avoid=()):
    if not password:
        raise ValueError("the password is empty")
    if len(password) > MAX_LENGTH:
        raise ValueError(f"the password is longer than {MAX_LENGTH} characters")
    # Very short words would match almost anything, so they are ignored.
    avoid = {word for word in map(lower_same_length, avoid) if len(word) >= 3}
    bits, kinds = estimate(password, common, avoid)
    advice = [ADVICE[kind] for kind in kinds]
    if len(password) < MIN_LENGTH:
        advice.append(f"Too short: use at least {MIN_LENGTH} characters, "
                      f"and {GOOD_LENGTH} or more if you can")
    elif len(password) < GOOD_LENGTH:
        advice.append(f"Longer is better: aim for {GOOD_LENGTH} or more characters")
    return {"rating": rate(bits, len(password)), "bits": bits, "advice": advice}


def format_report(result):
    """Build the report. It never contains any part of the password."""
    lines = [
        f"Rating:   {result['rating']}",
        f"Strength: about {result['bits']:.0f} bits",
        f"Time to guess after a leak, fast hash: "
        f"{readable_time(result['bits'], FAST_HASH)}",
        f"Time to guess after a leak, slow hash: "
        f"{readable_time(result['bits'], SLOW_HASH)}",
    ]
    if result["advice"]:
        lines.append("Advice:")
        lines += [f"  - {tip}" for tip in result["advice"]]
    lines.append("Note: this is a best case. Names and words outside the small "
                 "built-in list are not recognised.")
    return "\n".join(lines)


def read_password(from_stdin):
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    if not sys.stdin.isatty():
        raise ValueError("no terminal for the hidden prompt; use --stdin to pipe a password")
    return getpass.getpass("Password (hidden while you type): ")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true",
                        help="read one password from standard input instead of asking")
    parser.add_argument("--avoid", action="append", default=[], metavar="WORD",
                        help="a word that is easy to link to you, such as a pet's "
                             "name (can be used more than once)")
    args = parser.parse_args(argv)
    try:
        result = check(read_password(args.stdin), load_common(), args.avoid)
    except UnicodeError:
        # The original message could include part of the password.
        print("Error: the input is not valid text", file=sys.stderr)
        return 2
    except (ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled", file=sys.stderr)
        return 2
    print(format_report(result))
    return 0 if result["rating"] in ("Strong", "Very strong") else 1


if __name__ == "__main__":
    sys.exit(main())
