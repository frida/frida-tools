import io
import os
import select
import signal
import socket
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest import mock

from frida_tools.repl import DumbStdinReader


class DumbStdinReaderTestCase(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "pipes are not polled on Windows")
    def test_stops_with_open_pipe(self):
        for data in (b"", b"partial"):
            with self.subTest(data=data), self._pipe() as (reader, writer):
                os.write(writer.fileno(), data)
                request = self._start_read(reader)
                self.stopping.set()
                with self.assertRaises(EOFError):
                    request.result(timeout=2)

    @unittest.skipUnless(os.name == "posix", "sockets are not polled on Windows")
    def test_stops_between_requests(self):
        client, server = socket.socketpair()
        with client, server, client.makefile() as stdin, self._reader(stdin) as reader:
            request = self._start_read(reader)
            server.sendall(b"hello\n")
            self.assertEqual(request.result(timeout=2), "hello")

    @unittest.skipUnless(os.name == "posix", "pipes are not polled on Windows")
    def test_reads_ahead_and_returns_unterminated_last_line(self):
        with self._pipe() as (reader, writer):
            os.write(writer.fileno(), b"first\\\r\nsecond\n\nlast")
            writer.close()
            self.assertEqual(reader.read_line("> "), "first\\")
            self.assertEqual(reader.read_line("... "), "second")
            self.assertEqual(reader.read_line("> "), "")
            self.assertEqual(reader.read_line("> "), "last")
            with self.assertRaises(EOFError):
                reader.read_line("> ")

    @unittest.skipUnless(os.name == "posix", "pipes are not polled on Windows")
    def test_reads_split_utf8_character(self):
        with self._pipe() as (reader, writer):
            os.write(writer.fileno(), b"caf\xc3")
            request = self._start_read(reader)
            os.write(writer.fileno(), b"\xa9\n")
            self.assertEqual(request.result(timeout=2), "café")

    @unittest.skipUnless(os.name == "posix", "pipes are not polled on Windows")
    def test_interrupts_pending_read(self):
        with self._pipe() as (reader, _), mock.patch.object(self.stdout, "flush") as flush:
            request = self._start_read(reader)
            self.assertEqual(self.stdout.getvalue(), "> ")
            flush.assert_called()
            reader._cancel_line()
            with self.assertRaises(KeyboardInterrupt):
                request.result(timeout=2)
            self.assertTrue(reader._saw_sigint)

    def test_uses_input_for_windows_pipe(self):
        with mock.patch.object(os, "name", "nt"), mock.patch("builtins.input", wraps=input) as get_input:
            with self._pipe() as (reader, writer):
                os.write(writer.fileno(), b"hello\n")
                self.assertEqual(reader.read_line("> "), "hello")
                get_input.assert_called_once_with("> ")

    def test_uses_input_for_string_stream(self):
        with io.StringIO("hello\n") as stdin:
            self._check_input(stdin)

    def test_uses_input_for_regular_file(self):
        with tempfile.TemporaryFile(mode="w+") as stdin:
            stdin.write("hello\n")
            stdin.seek(0)
            self._check_input(stdin)

    def _check_input(self, stdin):
        with mock.patch("builtins.input", wraps=input) as get_input, self._reader(stdin) as reader:
            self.assertEqual(reader.read_line("> "), "hello")
            get_input.assert_called_once_with("> ")

    @contextmanager
    def _pipe(self):
        rfd, wfd = os.pipe()
        with os.fdopen(rfd, encoding="utf-8") as stdin, os.fdopen(wfd, "wb") as writer:
            with self._reader(stdin) as reader:
                yield reader, writer

    @contextmanager
    def _reader(self, stdin):
        self.stopping = threading.Event()
        self.stdout = io.StringIO()
        previous_handler = signal.getsignal(signal.SIGINT)
        with mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stdout", self.stdout):
            reader = DumbStdinReader(valid_until=self.stopping.is_set)
            try:
                yield reader
            finally:
                signal.signal(signal.SIGINT, previous_handler)
                self.stopping.set()
                reader._worker.join(timeout=2)
                self.assertFalse(reader._worker.is_alive())

    def _start_read(self, reader):
        waiting = threading.Event()
        poll = select.select

        def select_until_idle(*args):
            result = poll(*args)
            if not result[0]:
                waiting.set()
            return result

        executor = ThreadPoolExecutor(max_workers=1)
        self.addCleanup(executor.shutdown)
        with mock.patch.object(select, "select", select_until_idle):
            request = executor.submit(reader.read_line, "> ")
            self.assertTrue(waiting.wait(timeout=2))
        return request
