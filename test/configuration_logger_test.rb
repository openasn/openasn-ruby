# frozen_string_literal: true

require "test_helper"
require "open3"
require "rbconfig"
require "stringio"

# Configuration#logger hands back the configured logger, else Rails.logger,
# else a default on $stdout. That default is ::Logger wherever it loads.
# Ruby 4.0 made logger a bundled gem, so a bundle that does not list it
# cannot load it: requiring openasn there raised LoadError before a single
# lookup ran. The gem has no runtime dependencies to ask for logger with, so
# it carries its own stand-in (Configuration::FallbackLogger).
class ConfigurationLoggerTest < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  FALLBACK = OpenASN::Configuration::FallbackLogger
  LOGGER_IS_A_BUNDLED_GEM = RUBY_VERSION >= "4.0"

  # What an app does first: load the gem, log a line, look an IP up.
  BOOT = <<~'RUBY'
    require "openasn"
    OpenASN.configure { |c| c.data_dir = ARGV.fetch(0) }
    logger = OpenASN.configuration.logger
    puts "default_logger=#{logger.class}"
    logger.warn("still logging")
    puts "verdict=#{OpenASN.lookup("10.0.0.1").verdict}"
  RUBY

  # `require "logger"` failing the way it does in a bundle without logger,
  # for the Rubies whose standard library still carries it.
  WITHOUT_LOGGER = <<~'RUBY'
    class Object
      private

      def require(name)
        raise LoadError, "cannot load such file -- logger" if name == "logger"

        super
      end
    end
  RUBY

  def test_a_configured_logger_is_handed_back_untouched
    custom = Object.new
    config = OpenASN::Configuration.new
    config.logger = custom

    assert_same custom, config.logger
  end

  def test_rails_logger_is_the_default_inside_rails
    rails_logger = Object.new

    with_rails_logger(rails_logger) do
      assert_same rails_logger, OpenASN::Configuration.new.logger
    end
  end

  def test_the_default_is_a_stdlib_logger_on_stdout_from_info_up
    config = OpenASN::Configuration.new
    out, = capture_io do
      config.logger.debug("below the level")
      config.logger.info("a line")
    end

    assert_instance_of Logger, config.logger
    assert_equal Logger::INFO, config.logger.level
    assert_equal "openasn", config.logger.progname
    assert_match(/\AI, \[\S+ #\d+\]  INFO -- openasn: a line\n\z/, out)
  end

  def test_the_fallback_writes_the_lines_the_stdlib_default_writes
    ours = StringIO.new
    theirs = StringIO.new
    [FALLBACK.new(ours), Logger.new(theirs, level: Logger::INFO, progname: "openasn")].each do |logger|
      logger.debug("below the level")
      logger.info("a line")
      logger.warn { "from a block" }
      logger.error(:not_a_string)
      logger.fatal("fatal")
      logger.unknown("unknown")
    end

    stamp = /\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}/

    assert_match(/\AI, \[#{stamp} ##{Process.pid}\]  INFO -- openasn: a line\n/, ours.string)
    assert_equal without_timestamps(theirs.string), without_timestamps(ours.string)
  end

  def test_the_fallback_answers_true_and_never_runs_a_block_below_info
    io = StringIO.new
    logger = FALLBACK.new(io)

    assert(logger.debug { flunk "a debug block must not run" })
    assert logger.info("a line")
    assert_equal 1, io.string.lines.length
  end

  def test_requiring_the_gem_survives_a_logger_that_cannot_be_loaded
    out, err, status = boot("-I", File.join(ROOT, "lib"), "-e", WITHOUT_LOGGER + BOOT)

    assert_boots out, err, status, default: FALLBACK
  end

  # No RubyGems, so nothing but the standard library: on Ruby 4.0+ that is a
  # process without logger.
  def test_requiring_the_gem_without_rubygems
    out, err, status = boot("--disable-gems", "-I", File.join(ROOT, "lib"), "-e", BOOT)

    assert_boots out, err, status, default: LOGGER_IS_A_BUNDLED_GEM ? FALLBACK : Logger
  end

  # The case that was reported: a bundle that holds openasn and nothing
  # else, under a real Bundler. It stays offline: a path gem with no
  # dependencies leaves the declared source nothing to fetch.
  def test_requiring_the_gem_in_a_bundle_that_holds_nothing_else
    Dir.mktmpdir("openasn-bare-bundle") do |dir|
      gemfile = File.join(dir, "Gemfile")
      File.write(gemfile, %(source "https://rubygems.org"\ngem "openasn", path: #{ROOT.inspect}\n))
      out, err, status = boot("-rbundler/setup", "-e", BOOT,
                              env: { "BUNDLE_GEMFILE" => gemfile, "BUNDLE_USER_HOME" => File.join(dir, "home") })

      assert_boots out, err, status, default: LOGGER_IS_A_BUNDLED_GEM ? FALLBACK : Logger
    end
  end

  private

  # A child Ruby that inherits none of this process's Bundler and RubyGems
  # environment (`bundle exec rake test` would hand it the dev bundle, which
  # has logger through railties).
  def boot(*args, env: {})
    inherited = ENV.keys.grep(/\A(?:BUNDLE|GEM_|RUBYOPT\z|RUBYLIB\z)/).to_h { |key| [key, nil] }
    Open3.capture3(inherited.merge(env), RbConfig.ruby, *args, @test_data_dir)
  end

  def assert_boots(out, err, status, default:)
    assert_predicate status, :success?, err
    assert_includes out, "default_logger=#{default}\n"
    assert_match(/^W, \[\S+ #\d+\]  WARN -- openasn: still logging$/, out)
    assert_includes out, "verdict=private\n"
  end

  def without_timestamps(log)
    log.gsub(/\[\S+ #/, "[TIME #")
  end

  # Rails is a real constant when the generator tests share the process and
  # absent when this file runs alone.
  def with_rails_logger(logger)
    if defined?(::Rails)
      ::Rails.stubs(:logger).returns(logger)
      return yield
    end

    Object.const_set(:Rails, Module.new { define_singleton_method(:logger) { logger } })
    begin
      yield
    ensure
      Object.send(:remove_const, :Rails)
    end
  end
end
