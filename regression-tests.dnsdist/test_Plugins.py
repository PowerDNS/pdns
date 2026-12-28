#!/usr/bin/env python

import base64
import os
import time
import unittest
from dnsdisttests import DNSDistTest, pickAvailablePort


@unittest.skipUnless("RUN_PLUGIN_TESTS" in os.environ, "Plugin tests are not enabled")
class TestDemoPlugin(DNSDistTest):
    _consoleKey = DNSDistTest.generateConsoleKey()
    _consoleKeyB64 = base64.b64encode(_consoleKey).decode("ascii")
    _consolePort = pickAvailablePort()
    _pluginsPath = os.path.join(
        os.path.dirname(os.environ["DNSDISTBIN"]),
        "plugins"
    ) + os.sep

    _config_params = ["_consoleKeyB64", "_consolePort", "_pluginsPath"]
    _config_template = """
    setKey("%s")
    controlSocket("127.0.0.1:%d")

    loadPlugin("%s", "demo")

    -- Confirm we can use new Lua bindings right away
    assert(demoPluginHello("test") == "Hello from demo plugin: test")
    """

    def testCustomMetricValue(self):
        """
        Test the demo plugin custom metric
        This checks if the maintenance callback is properly invoked
        """
        helloMessage = self.sendConsoleCommand("demoPluginHello('test')")
        self.assertEqual(helloMessage, "Hello from demo plugin: test\n")
        count1 = int(self.sendConsoleCommand("getMetric('demo-plugin-maintenance-loops')"))
        self.assertEqual(count1, 0)
        time.sleep(1)
        count2 = int(self.sendConsoleCommand("getMetric('demo-plugin-maintenance-loops')"))
        self.assertEqual(count2, 1)
        time.sleep(3)
        count3 = int(self.sendConsoleCommand("getMetric('demo-plugin-maintenance-loops')"))
        self.assertGreater(count3, count2)


@unittest.skipUnless("RUN_PLUGIN_TESTS" in os.environ, "Plugin tests are not enabled")
class TestDemoPluginYAML(DNSDistTest):
    _consoleKey = DNSDistTest.generateConsoleKey()
    _consoleKeyB64 = base64.b64encode(_consoleKey).decode("ascii")
    _consolePort = pickAvailablePort()
    _pluginsPath = os.path.join(
        os.path.dirname(os.environ["DNSDISTBIN"]),
        "plugins"
    ) + os.sep

    _yaml_config_params = ["_consoleKeyB64", "_consolePort", "_pluginsPath"]
    _yaml_config_template = """---
console:
  key: %s
  listen_address: "127.0.0.1:%d"

plugins:
  load:
    - name: demo
      path: %s
    """

    def testCustomMetricValue(self):
        """
        Test the demo plugin custom metric
        This checks if the maintenance callback is properly invoked
        """
        helloMessage = self.sendConsoleCommand("demoPluginHello('test')")
        self.assertEqual(helloMessage, "Hello from demo plugin: test\n")
        count1 = int(self.sendConsoleCommand("getMetric('demo-plugin-maintenance-loops')"))
        self.assertEqual(count1, 0)
        time.sleep(1)
        count2 = int(self.sendConsoleCommand("getMetric('demo-plugin-maintenance-loops')"))
        self.assertEqual(count2, 1)
        time.sleep(3)
        count3 = int(self.sendConsoleCommand("getMetric('demo-plugin-maintenance-loops')"))
        self.assertGreater(count3, count2)
