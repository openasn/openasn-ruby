# frozen_string_literal: true

require "test_helper"

class ConfigurationDirectoryTest < Minitest::Test
  def test_non_rails_cache_uses_the_user_directory_and_respects_overrides
    keys = %w[OPENASN_DATA_DIR XDG_CACHE_HOME LOCALAPPDATA]
    saved = keys.to_h { |key| [key, ENV.delete(key)] }
    Rails.stubs(:root).returns(nil) if defined?(Rails)
    ENV["XDG_CACHE_HOME"] = "relative"
    assert_equal File.join(Dir.home, ".cache", "openasn", "ruby"), OpenASN::Configuration.new.data_dir
    ENV["XDG_CACHE_HOME"] = @test_data_dir
    assert_equal File.join(@test_data_dir, "openasn", "ruby"), OpenASN::Configuration.new.data_dir
    ENV["OPENASN_DATA_DIR"] = @test_data_dir
    config = OpenASN::Configuration.new
    assert_equal @test_data_dir, config.data_dir
    config.data_dir = "explicit"
    assert_equal "explicit", config.data_dir
  ensure
    saved&.each { |key, value| ENV[key] = value }
  end
end
