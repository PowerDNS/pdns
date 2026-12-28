#include <iostream>

#include "dnsdist-metrics.hh"
#include "dnsdist-plugins.hh"
#include "ext/luawrapper/include/LuaContext.hpp"


static std::optional<dnsdist::plugins::Error> configurationDone()
{
  std::cerr << __PRETTY_FUNCTION__ << std::endl;

  if (auto result = dnsdist::metrics::declareCustomMetric("demo-plugin-maintenance-loops", "counter", "Number of times 'regularMaintenance' has been invoked in the plugin", std::nullopt, false); result != std::nullopt) {
    return result;
  };

  return std::nullopt;
}

static void regularMaintenance()
{
  std::cerr << __PRETTY_FUNCTION__ << std::endl;

  auto updateResult = dnsdist::metrics::incrementCustomCounter("demo-plugin-maintenance-loops", 1, std::nullopt);
  if (auto *err = std::get_if<std::string>(&updateResult)) {
    throw std::runtime_error(*err);
  }
}

static void unloading()
{
  std::cerr << __PRETTY_FUNCTION__ << std::endl;

  auto result = dnsdist::metrics::getCustomMetric("demo-plugin-maintenance-loops", std::nullopt);
  if (auto *value = std::get_if<double>(&result)) {
    auto updateResult = dnsdist::metrics::decrementCustomCounter("demo-plugin-maintenance-loops", static_cast<uint64_t>(*value), std::nullopt);
    if (auto *decErr = std::get_if<std::string>(&updateResult)) {
      throw std::runtime_error(*decErr);
    }
  } else {
    throw std::runtime_error(std::get<std::string>(result));
  }
}

static void addLuaBindings(LuaContext& luaCtx, [[maybe_unused]] bool client)
{
  luaCtx.writeFunction("demoPluginHello", [](const std::string& hello) {
      return "Hello from demo plugin: " + hello;
  });
}


struct DemoPlugin
{
  DemoPlugin() noexcept
  {
    const dnsdist::plugins::PluginDescription demoPluginDescription{
      .d_addLuaBindings = addLuaBindings,
      .d_configurationDone = configurationDone,
      .d_maintenance = regularMaintenance,
      .d_destroy = unloading,
    };
    auto error = dnsdist::plugins::registerNewPlugin("demo", demoPluginDescription);
    if (error.has_value()) {
      std::cerr << "Error registering the demo plugin: " << error.value() << std::endl;
    }
  }
};

static const DemoPlugin s_plugin;
