# frozen_string_literal: true

require "date"
require "time"

module Synology
  module LDAP
    module AttributeParsing
      private

      def parse_date(raw)
        return nil unless raw
        Date.strptime(raw, "%Y%m%d%H%M%S%Z")
      rescue Date::Error
        nil
      end

      def parse_time(raw)
        return nil unless raw
        Time.strptime(raw, "%Y%m%d%H%M%S%Z").utc
      rescue ArgumentError
        nil
      end
    end
  end
end
