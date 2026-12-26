# frozen_string_literal: true

require "test_helper"
require "rails/generators"
require "generators/openasn/install/install_generator"
require "yaml"

class GeneratorTest < Minitest::Test
  def setup
    super
    @dest = Dir.mktmpdir("openasn-generator-test")
    FileUtils.mkdir_p(File.join(@dest, "config"))
  end

  def teardown
    FileUtils.remove_entry(@dest) if @dest && Dir.exist?(@dest)
    super
  end

  def run_generator
    capture_io do
      Openasn::Generators::InstallGenerator.start([], destination_root: @dest)
    end
  end

  def test_creates_initializer_with_shadow_mode_guidance
    output, = run_generator
    assert_includes output, "OpenASN.dataset_info"
    refute_includes output, ".to_h"
    initializer = File.read(File.join(@dest, "config/initializers/openasn.rb"))
    assert_includes initializer, "OpenASN.configure"
    assert_includes initializer, "Shadow mode"
    assert_includes initializer, "OpenASN.try_lookup"
    refute_includes initializer, ".to_h"
    refute_includes initializer, "Rack::Attack"
    defaults = initializer.scan(/^  #   (\w+): (true|false)/).to_h { |key, value| [key.to_sym, value == "true"] }
    assert_equal OpenASN::Configuration::TIER_B_DEFAULTS, defaults
  end

  def test_wires_solid_queue_recurring_yml_when_present
    File.write(File.join(@dest, "config/recurring.yml"), <<~YAML)
      production:
        cleanup:
          class: CleanupJob

      development:
        cleanup:
          class: CleanupJob
    YAML

    run_generator
    recurring = File.read(File.join(@dest, "config/recurring.yml"))
    assert_includes recurring, "OpenASN::UpdateJob"
    assert_includes recurring, "4:12am UTC"
    assert_equal 1, recurring.scan(/^production:/).count

    parsed = YAML.load_file(File.join(@dest, "config/recurring.yml"))
    assert_equal "CleanupJob", parsed.dig("production", "cleanup", "class")
    assert_equal "OpenASN::UpdateJob", parsed.dig("production", "openasn_update", "class")
    assert_equal "CleanupJob", parsed.dig("development", "cleanup", "class")

    # idempotent: running again must not duplicate the entry
    run_generator
    recurring = File.read(File.join(@dest, "config/recurring.yml"))
    assert_equal 1, recurring.scan("OpenASN::UpdateJob").count
    assert_equal 1, recurring.scan(/^production:/).count
  end

  def test_creates_production_environment_when_recurring_yml_has_no_production
    File.write(File.join(@dest, "config/recurring.yml"), "development:\n  cleanup:\n    class: CleanupJob\n")

    run_generator

    parsed = YAML.load_file(File.join(@dest, "config/recurring.yml"))
    assert_equal "OpenASN::UpdateJob", parsed.dig("production", "openasn_update", "class")
    assert_equal "CleanupJob", parsed.dig("development", "cleanup", "class")
  end

  def test_only_a_production_schedule_counts_and_comments_survive
    file = File.join(@dest, "config/recurring.yml")
    File.write(file, <<~YAML)
      development:
        local:
          class: OpenASN::UpdateJob
      # Keep the following jobs
      production: &live # hosted
          cleanup:
              class: CleanupJob
      staging:
        tasks:
          class: OtherJob
    YAML
    run_generator
    recurring = File.read(file)
    assert_includes recurring, "# Keep the following jobs"
    parsed = YAML.safe_load(recurring, aliases: true)
    assert_equal "OpenASN::UpdateJob", parsed.dig("production", "openasn_update", "class")
    assert_equal "CleanupJob", parsed.dig("production", "cleanup", "class")
    assert_equal "OtherJob", parsed.dig("staging", "tasks", "class")
    assert_equal "OpenASN::UpdateJob", parsed.dig("development", "local", "class")
    run_generator
    assert_equal recurring, File.read(file)
  end

  def test_a_comment_alone_is_not_a_schedule
    file = File.join(@dest, "config/recurring.yml")
    File.write(file, "production:\n  # class: OpenASN::UpdateJob\n")
    run_generator
    assert_equal "OpenASN::UpdateJob", YAML.safe_load_file(file).dig("production", "openasn_update", "class")
  end

  def test_never_overwrites_ambiguous_jobs_templates_or_other_environments
    file = File.join(@dest, "config/recurring.yml")
    ["production:\n  openasn_update:\n    class: CustomJob\n",
     "production: &live\n  cleanup:\n    class: CleanupJob\nstaging: *live\n",
     "production: { cleanup: { class: CleanupJob } }\n",
     "production:\n  value: <%= raise 'do not run ERB' %>\n", "production: [\n"].each do |original|
      File.write(file, original)
      output, = run_generator
      assert_includes output, "manually"
      assert_equal original, File.read(file)
    end
  end

  def test_skips_recurring_wiring_gracefully_without_solid_queue
    run_generator
    refute File.exist?(File.join(@dest, "config/recurring.yml"))
  end
end
