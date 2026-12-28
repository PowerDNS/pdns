Plugin system
=============

.. warning::
  The plugin system is experimental and not compiled by default. You will need to compile dnsdist from source using the ``-Dplugins`` option.

:program:`dnsdist`, when compiled with plugins support, can load additional third party plugins, to extend the available functionality. This is useful to add features that are too specific to be merged into :program:`dnsdist` without having to maintain a fork of the source code.

Here's a configuration example to make :program:`dnsdist` load an example plugin:

.. md-tab-set::

  .. md-tab-item:: YAML

    The :ref:`plugins <yaml-settings-PluginsConfiguration>` key is used to list plugins to load on startup. The provided plugins can then immediately start working, for example providing additional Lua functions. The example below will load the plugin found at ``/usr/local/lib/dnsdist/example.so``.

    .. code-block:: yaml

      plugins:
        load:
          - name: example
            path: /usr/local/lib/dnsdist/

  .. md-tab-item:: Lua

    The :func:`loadPlugin` directive can be used to load a plugin. Plugin can immediately start working, for example provifing additional Lua functions that can be used right away. The example below will load the plugin found at ``/usr/local/lib/dnsdist/example.so`` and use a new Lua function provided by it.

    .. code-block:: lua

      loadPlugin('/usr/local/lib/dnsdist/', 'example')
      helloFromExamplePlugin()

Creating plugins
----------------

To create a plugin, you will need to implement it in C++ and build it with meson. The plugin can then be built using dnsdist source and it can access every function from dnsdist. For a quick example of an existing plugin, check the demo plugin in ``plugins/demo`` directory of dnsdist source code.

Writing an example plugin
~~~~~~~~~~~~~~~~~~~~~~~~~

The plugin must be built using meson and it's script must provide ``plugin_sources``, ``plugin_extras`` and ``plugin_deps``. At a minimum, to be useful, the plugin must depend on at least ``dep_pdns`` and, if defining Lua functions, ``dep_lua``. Check out ``meson.build`` in source code directory for more available dependencies:

.. code-block:: meson

  plugin_sources = files(
    'example.cc',
  )

  plugin_extras = files(
  )

  plugin_deps = [dep_pdns, dep_lua]

You can, of course, also define your own dependencies, as in any other meson build.

The plugin will be implemented in ``example.cc``. When :func:`loadPlugin` is invoked, our plugin will be loaded as a dynamic library, but nothing else will happen until our plugin registers itself and provides plugin lifecycle hooks. To do that, we can declare a static object representing our plugin, which will be initialized on library load:

.. code-block:: cpp

  struct ExamplePlugin
  {
    ExamplePlugin() noexcept
    {
      const dnsdist::plugins::PluginDescription examplePluginDescription{
        .d_addLuaBindings = addLuaBindings,
        .d_configurationDone = configurationDone,
        .d_maintenance = regularMaintenance,
        .d_destroy = unloading,
      };
      auto error = dnsdist::plugins::registerNewPlugin("example", examplePluginDescription);
      if (error.has_value()) {
        std::cerr << "Error registering the example plugin: " << error.value() << std::endl;
      }
    }
  };

  static const ExamplePlugin s_plugin;

As seen above, we can define a function to add additional Lua bindings as well as some lifecycle hooks. To add lua bindings, we can provide a function to ``d_addLuaBindings``:

.. code-block:: cpp

  static void addLuaBindings(LuaContext& luaCtx, [[maybe_unused]] bool client)
  {
      luaCtx.writeFunction("helloFromExamplePlugin", []() {
          return "Hello from example plugin!";
    });
  }

Other functions are invoked in different parts of the lifecycle:

* ``d_configurationDone`` when all the configuration is loaded and done
* ``d_maintenance`` is invoked periodically (once every second)
* ``d_destroy`` is invoked when exiting gracefully (not guaranteed to be invoked)

Compiling the plugin
~~~~~~~~~~~~~~~~~~~~

Follow the :ref:`installation instructions from source <Installing-from-source>`, drop your plugin into the ``plugins`` directory and use the ``plugins`` meson option to set a list of plugins to compile:

.. code-block:: sh

  # Replace with actual dnsdist source directory
  cp -r example dnsdist-source-dir/plugins
  cd dnsdist-source-dir
  meson setup -Dplugins=example build
  meson compile -C build

This will also compile dnsdist with plugin support at ``build/dnsdist`` and our example plugin at ``build/plugins/example.so``.

Development tips
~~~~~~~~~~~~~~~~

* Try using a symlink instead of copying your plugin into the dnsdist source directory, if you wish to work on it in a different place and still take advantage of tools that may depend on the whole PowerDNS source tree (like language servers).
* Use :doc:`custom metrics <../reference/custommetrics>` to easily expose metrics from your plugin.
* Some parts of dnsdist may be hard to extend with plugins, but adding custom :doc:`key value stores <../reference/kvs>`, :doc:`actions <../reference/actions>` and :doc:`rules <../reference/selectors>` can easily be done by extending corresponding base classes and providing Lua bindings for creation.
