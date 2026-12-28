/*
 * This file is part of PowerDNS or dnsdist.
 * Copyright -- PowerDNS.COM B.V. and its contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of version 2 of the GNU General Public License as
 * published by the Free Software Foundation.
 *
 * In addition, for the avoidance of any doubt, permission is granted to
 * link this program with OpenSSL and to (re)distribute the binaries
 * produced as the result of such linking.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */
#include "dnsdist-plugins.hh"
#include "dnsdist-configuration.hh"
#include "dnsdist-lua.hh"
#include <filesystem>

namespace dnsdist::plugins
{
std::optional<Error> registerNewPlugin(const std::string& name, const PluginDescription& description)
{
  try {
    dnsdist::configuration::updateImmutableConfiguration([name, description](dnsdist::configuration::ImmutableConfiguration& immutable) {
      auto& entry = immutable.d_plugins[name];
      if (entry.d_handle != nullptr) {
        throw std::runtime_error("Trying to register a plugin named " + name + " that has already been registered");
      }
      entry.d_description = description;
    });
    if (description.d_addLuaBindings) {
      description.d_addLuaBindings(*(g_lua.lock()), false);
    }
  }
  catch (const std::exception& exp) {
    return exp.what();
  }
  return std::nullopt;
}

std::optional<Error> loadPlugin(const std::string& path, const std::string& pluginName)
{
  if (dnsdist::configuration::isImmutableConfigurationDone()) {
    return "Attempting to load a plugin after the configuration phase";
  }

  auto libraryPath = std::filesystem::path(path);
  libraryPath.append(pluginName + ".so");
  PluginLibraryHandle handle(dlopen(libraryPath.c_str(), RTLD_NOW | RTLD_LOCAL), dlclose);
  if (!handle) {
    // NOLINTNEXTLINE(concurrency-mt-unsafe): only called from the main thread
    return dlerror();
  }

  try {
    dnsdist::configuration::updateImmutableConfiguration([&pluginName, &handle](dnsdist::configuration::ImmutableConfiguration& immutable) {
      immutable.d_plugins[pluginName].d_handle = std::move(handle);
    });
  }
  catch (const std::exception& exp) {
    return exp.what();
  }
  return std::nullopt;
}

void runMaintenanceCallbacks()
{
  const auto& immutableConfig = dnsdist::configuration::getImmutableConfiguration();
  for (const auto& plugin : immutableConfig.d_plugins) {
    const auto& name = plugin.first;
    const auto& description = plugin.second.d_description;
    if (!description.d_maintenance) {
      continue;
    }
    try {
      description.d_maintenance();
    }
    catch (const std::exception& exp) {
      VERBOSESLOG(infolog("Exception in the maintenance callback of plugin '%s': %s", name, exp.what()),
                  dnsdist::logging::getTopLogger("plugins")->error(Logr::Info, exp.what(), "Exception in the maintenance callback of a plugin", "pluginName", Logging::Loggable(name)));
    }
  }
}

void runConfigurationDoneCallbacks()
{
  const auto& immutable = dnsdist::configuration::getImmutableConfiguration();
  for (const auto& plugin : immutable.d_plugins) {
    const auto& name = plugin.first;
    const auto& description = plugin.second.d_description;
    if (!description.d_configurationDone) {
      continue;
    }
    auto error = description.d_configurationDone();
    if (error.has_value()) {
      SLOG(errlog("Error in the 'configuration done' callback of plugin '%s': %s", name, error.value()),
           dnsdist::logging::getTopLogger("plugins")->error(Logr::Info, error.value(), "Error in the 'configuration done' callback of a plugin", "pluginName", Logging::Loggable(name)));
    }
  }
}

void destroyPlugins()
{
  const auto& immutableConfig = dnsdist::configuration::getImmutableConfiguration();
  for (const auto& plugin : immutableConfig.d_plugins) {
    const auto& name = plugin.first;
    const auto& description = plugin.second.d_description;
    if (!description.d_destroy) {
      continue;
    }
    try {
      description.d_destroy();
    }
    catch (const std::exception& exp) {
      VERBOSESLOG(infolog("Exception in the destroy callback of plugin '%s': %s", name, exp.what()),
                  dnsdist::logging::getTopLogger("plugins")->error(Logr::Info, exp.what(), "Exception in the destroy callback of a plugin", "pluginName", Logging::Loggable(name)));
    }
  }
}

}
