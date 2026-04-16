# frozen_string_literal: true

module Synology
  module LDAP
    class Configuration
      attr_accessor :host, :base_dn, :bind_dn, :bind_password
      attr_reader :port, :tls

      def initialize
        @port = 389
        @tls = false
        @port_explicitly_set = false
      end

      def port=(value)
        @port = value.to_i
        @port_explicitly_set = true
      end

      def tls=(value)
        @tls = value
        @port = 636 if value && !@port_explicitly_set
      end
    end
  end
end
