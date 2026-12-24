import contextlib
import io
import time
import unittest
from unittest import mock

import password_strength_checker as psc

COMMON = psc.load_common()


def rating(password, avoid=()):
    return psc.check(password, COMMON, avoid)["rating"]


def kinds(password, avoid=frozenset()):
    return psc.estimate(password, COMMON, avoid)[1]


class RatingTests(unittest.TestCase):
    def test_common_passwords_are_very_weak(self):
        for password in ("password", "123456", "qwerty", "iloveyou", "letmein"):
            with self.subTest(password=password):
                self.assertEqual(rating(password), "Very weak")

    def test_simple_disguises_do_not_help(self):
        for password in ("P@ssw0rd", "PASSWORD", "Password2024", "Dr4gon1234"):
            with self.subTest(password=password):
                self.assertEqual(rating(password), "Very weak")

    def test_long_random_password_is_very_strong(self):
        self.assertEqual(rating("vK8#tq2Lw!Zr5@Xn"), "Very strong")

    def test_random_but_short_password_is_at_most_weak(self):
        self.assertEqual(rating("x9#Kq2!"), "Weak")

    def test_long_but_repeated_is_not_strong(self):
        self.assertEqual(rating("a" * 60), "Very weak")
        self.assertEqual(rating("abcabcabcabcabcabc"), "Very weak")

    def test_adding_random_characters_never_lowers_the_score(self):
        text = "gT7&wZ2)mQ9(rL4"
        scores = [psc.estimate(text[:n], COMMON)[0] for n in range(1, len(text) + 1)]
        self.assertEqual(scores, sorted(scores))


class PatternTests(unittest.TestCase):
    def test_each_pattern_is_found(self):
        cases = {"xK#sunshine": "common", "gM!asdfgh": "sequence",
                 "gM!9876": "sequence", "gM!zzzzz": "repeat",
                 "gM!kTkTkT": "repeat", "gM!1987": "year",
                 "gM!12-08-1995": "date"}
        for password, kind in cases.items():
            with self.subTest(password=password):
                self.assertIn(kind, kinds(password))

    def test_leet_one_can_be_i_or_l(self):
        self.assertIn("common", kinds("pr1ncess"))
        self.assertIn("common", kinds("f1ower"))

    def test_avoid_words_lower_the_score(self):
        password = "Bruno#Kx7Lq"
        self.assertLess(psc.check(password, COMMON, ["bruno"])["bits"],
                        psc.check(password, COMMON)["bits"])
        self.assertIn("avoid", kinds("Brun0#Kx", {"bruno"}))

    def test_very_short_avoid_words_are_ignored(self):
        self.assertEqual(psc.check("gT7&wZ2)", COMMON, ["g", ""]),
                         psc.check("gT7&wZ2)", COMMON))


class InputTests(unittest.TestCase):
    def test_unusual_characters(self):
        for password in ("пароль-сложный", "密码密码", "İstanbul", "😀😀😀😀", "\x00\n\t", "    "):
            with self.subTest(password=ascii(password)):
                self.assertGreater(psc.check(password, COMMON)["bits"], 0)

    def test_empty_and_too_long_are_rejected(self):
        for password in ("", "a" * (psc.MAX_LENGTH + 1)):
            with self.assertRaises(ValueError):
                psc.check(password, COMMON)

    def test_longest_input_is_quick(self):
        started = time.perf_counter()
        for password in ("a" * 128, "ab" * 64, "password" * 16, "aab" * 42):
            psc.check(password, COMMON)
        self.assertLess(time.perf_counter() - started, 5)


class TimeTests(unittest.TestCase):
    def test_readable_time(self):
        self.assertEqual(psc.readable_time(1, 1), "about 1 second")
        self.assertEqual(psc.readable_time(8, 1), "about 2 minutes")
        self.assertEqual(psc.readable_time(5, 1000), "less than a second")
        self.assertEqual(psc.readable_time(800, 1), "more than 1,000 years")


class CommandLineTests(unittest.TestCase):
    def run_main(self, text, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(text)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = psc.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_main("password\n", "--stdin")[0], 1)
        self.assertEqual(self.run_main("vK8#tq2Lw!Zr5@Xn\r\n", "--stdin")[0], 0)
        self.assertEqual(self.run_main("\n", "--stdin")[0], 2)

    def test_password_is_never_printed(self):
        for password in ("Zebra!sunshine!77", "x9#Kq2!", "q" * 200):
            _, out, err = self.run_main(password + "\n", "--stdin")
            self.assertNotIn(password, out + err)
        self.assertNotIn("sunshine", self.run_main("Zebra!sunshine!77\n", "--stdin")[1])

    def test_report_says_it_is_a_best_case(self):
        self.assertIn("best case", self.run_main("vK8#tq2Lw!Zr5@Xn\n", "--stdin")[1])

    def test_piping_without_stdin_option_is_explained(self):
        code, _, err = self.run_main("password\n")
        self.assertEqual(code, 2)
        self.assertIn("--stdin", err)

    def test_hidden_prompt_is_used_in_a_terminal(self):
        terminal = mock.Mock()
        terminal.isatty.return_value = True
        with mock.patch("sys.stdin", terminal), \
                mock.patch("getpass.getpass", return_value="secret-one") as ask:
            self.assertEqual(psc.read_password(False), "secret-one")
        ask.assert_called_once()


if __name__ == "__main__":
    unittest.main()
