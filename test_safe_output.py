import unittest
from safe_output import render_name
class TestOutput(unittest.TestCase):
    def test_escape(self):
        self.assertEqual(render_name('<script>'), '<p>&lt;script&gt;</p>')
    def test_normal(self):
        self.assertEqual(render_name('Alice'), '<p>Alice</p>')
