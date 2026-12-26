# frozen_string_literal: true

require "rails/generators/base"
require "yaml"

module Openasn
  module Generators
    # rails generate openasn:install
    #
    # Creates the initializer and wires the daily update job into Solid
    # Queue's recurring.yml when present. No migrations — OpenASN is
    # file-based by design (storage/openasn/), nothing touches your DB.
    class InstallGenerator < Rails::Generators::Base
      source_root File.expand_path("templates", __dir__)

      RECURRING_JOB = <<~YAML
        # Added by `rails g openasn:install` — daily IP-origin data refresh
        openasn_update:
          class: OpenASN::UpdateJob
          queue: default
          schedule: every day at 4:12am UTC
      YAML

      def create_initializer
        template "openasn.rb", "config/initializers/openasn.rb"
      end

      def wire_recurring_job
        recurring = "config/recurring.yml"
        unless File.exist?(File.expand_path(recurring, destination_root))
          say_status :skipped, "#{recurring} not found — schedule OpenASN::UpdateJob with your own scheduler (see README)", :yellow
          return
        end

        path = File.expand_path(recurring, destination_root)
        previous = File.read(path)
        updated = recurring_with_openasn_job(previous)
        if updated == previous
          say_status :identical, "#{recurring} already schedules OpenASN::UpdateJob in production", :blue
        elsif updated
          File.write(path, updated)
          say_status :updated, "#{recurring} schedules OpenASN::UpdateJob in production", :green
        else
          say_status :skipped, "Kept #{recurring} unchanged. Add or check a production schedule for OpenASN::UpdateJob manually.", :yellow
        end
      end

      def display_post_install_message
        say ""
        say "OpenASN can now look up network types offline.", :green
        say "  1. Review the list sources and storage path in config/initializers/openasn.rb."
        say "  2. Install current data with bin/rails runner 'OpenASN.update!'"
        say "  3. Check that your queue runs OpenASN::UpdateJob daily."
        say "  4. Check OpenASN.dataset_info[:built_at] and [:origin] after the first update."
        say ""
        say "Start in shadow mode. Measure the effect on your users before changing access."
        say "Use result.verdict for aggregate counts. The full result contains the IP address."
        say ""
      end

      private

      # Preserve comments, anchors and other environments. Refuse an edit if
      # we cannot prove what it changes. In particular never evaluate ERB.
      def recurring_with_openasn_job(contents)
        return if contents.include?("<%") || YAML.parse_stream(contents).children.size > 1

        original = YAML.safe_load(contents, aliases: true) || {}
        return unless original.is_a?(Hash)

        production = original.fetch("production", {}) || {}
        return unless production.is_a?(Hash)
        return contents if production.values.any? { |job| job.is_a?(Hash) && job["class"] == "OpenASN::UpdateJob" }
        return if production.key?("openasn_update")

        lines = contents.lines
        if original.key?("production")
          headers = lines.each_index.select { |i| lines[i].match?(/\Aproduction:[ \t]*(?:&[\w-]+[ \t]*)?(?:#.*)?$/) }
          return unless headers.size == 1

          index = headers.first + 1
          first = lines.drop(index).find { |line| !line.match?(/\A\s*(?:#|$)/) }
          width = first && first[/\A +/]&.length
          lines[index - 1] = lines[index - 1].chomp + "\n"
          lines.insert(index, indent(RECURRING_JOB, width || 2))
          updated = lines.join
        else
          updated = "#{contents.rstrip}\n\nproduction:\n#{indent(RECURRING_JOB, 2)}"
        end

        expected = original.merge("production" => production.merge(YAML.safe_load(RECURRING_JOB)))
        updated if YAML.safe_load(updated, aliases: true) == expected
      rescue Psych::Exception
        nil
      end

      def indent(text, spaces)
        prefix = " " * spaces
        text.lines.map { |line| line == "\n" ? line : "#{prefix}#{line}" }.join
      end
    end
  end
end
