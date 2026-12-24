# Password Strength Checker

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

A small Python tool that estimates **how hard a password is to guess** and explains why. Many websites only count capitals, digits and symbols, so they accept `P@ssw0rd2024`. Attackers try patterns like that first, and this tool looks for them.

## What it looks for

- Very common passwords and words, including disguises such as `P@ssw0rd`
- Sequences such as `1234`, `dcba` or `qwerty`
- Repeated characters or parts, such as `zzzz` or `abcabc`
- Years and dates
- Words that are easy to link to you, which you give with `--avoid`
- Length: under 8 characters is never rated above Weak, and 15 or more is recommended

It then finds the cheapest way to build the password from these patterns and random characters. The cost is shown in **bits**: each extra bit doubles the number of guesses.

| Rating | Bits |
| --- | --- |
| Very weak | under 28 |
| Weak | 28 to 39 |
| Fair | 40 to 59 |
| Strong | 60 to 79 |
| Very strong | 80 or more |

## How to run

Python 3.10 or newer, no extra packages.

```
python password_strength_checker.py
python password_strength_checker.py --avoid bruno --avoid rover
```

It asks for the password with a hidden prompt. For scripts, `--stdin` reads one password from standard input instead.

The exit code is `0` for Strong or Very strong, `1` for anything lower and `2` if the check could not be made.

## Privacy

The password stays on your computer. It is never printed, saved or sent anywhere, and the tool makes no network connections. You cannot give the password as a command-line argument, because it would then be saved in your shell history.

Words given with `--avoid` do go into your shell history, so never put a password there.

## Example output

Real output for made-up passwords, piped in with `--stdin` so you can see what was tested. Do not type a real password into a command like this.

```
$ echo 'P@ssw0rd2024' | python password_strength_checker.py --stdin
Rating:   Very weak
Strength: about 19 bits
Time to guess after a leak, fast hash: less than a second
Time to guess after a leak, slow hash: about 26 seconds
Advice:
  - Contains a very common password or word
  - Contains something that looks like a year
  - Longer is better: aim for 15 or more characters
Note: this is a best case. Names and words outside the small built-in list are not recognised.

$ echo 'Bruno#Kx7Lq' | python password_strength_checker.py --stdin --avoid bruno
Rating:   Fair
Strength: about 43 bits
Time to guess after a leak, fast hash: about 9 minutes
Time to guess after a leak, slow hash: about 18 years
Advice:
  - Contains one of the words you asked to avoid
  - Longer is better: aim for 15 or more characters
Note: this is a best case. Names and words outside the small built-in list are not recognised.

$ echo 'vK8#tq2Lw!Zr5@Xn' | python password_strength_checker.py --stdin
Rating:   Very strong
Strength: about 105 bits
Time to guess after a leak, fast hash: more than 1,000 years
Time to guess after a leak, slow hash: more than 1,000 years
Note: this is a best case. Names and words outside the small built-in list are not recognised.
```

The two times assume a website's password database has leaked. A fast hash allows about 10 billion guesses per second, and a slow hash made for passwords about 10,000.

## Limits

- **The result is a best case.** The built-in list, [common_passwords.txt](common_passwords.txt), is small, while attackers use lists with millions of entries. Names, ordinary words, song lyrics and famous phrases outside the list look random to this tool, so it rates `correct horse battery staple` as very strong even though that phrase is well known.
- It does not know whether a password has already leaked.
- The guessing speeds are rough assumptions. Real speeds depend on the hash and the hardware.
- A strong password is only safe if you use it on one site. A password manager and two-factor authentication help more than any single password.

## Run the tests

```
python -m unittest -v
```

The same tests run on GitHub Actions for Python 3.10 and 3.13.
