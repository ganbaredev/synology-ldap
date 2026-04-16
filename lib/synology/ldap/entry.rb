# frozen_string_literal: true

module Synology
  module LDAP
    class Entry
      ATTR_MAP = {}.freeze

      include AttributeParsing

      attr_reader :ldap_attrs

      def initialize(ldap_attrs:, client:)
        @ldap_attrs = ldap_attrs
        @client = client
      end

      class << self
        private

        def to_ldap_attrs(attrs)
          attrs.transform_keys { |key| self::ATTR_MAP.fetch(key.to_sym, key.to_s) }
        end
      end

      private

      def ldap_attr(key)
        ldap_name = self.class::ATTR_MAP.fetch(key, key.to_s).downcase
        @ldap_attrs[ldap_name]&.first
      end
    end
  end
end
