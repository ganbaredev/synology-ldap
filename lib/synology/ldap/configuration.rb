# frozen_string_literal: true

module Synology
  module LDAP
    class Configuration
      attr_accessor :host, :base_dn, :bind_name, :bind_password, :verify_cert
      attr_reader :port, :encrypted

      def initialize
        @port = 389
        @encrypted = false
        @verify_cert = true
        @port_explicitly_set = false
      end

      def port=(value)
        @port = value.to_i
        @port_explicitly_set = true
      end

      def encrypted=(value)
        @encrypted = value
        @port = 636 if value && !@port_explicitly_set
      end

      def inspect
        "#<#{self.class} host=#{@host.inspect} port=#{@port} base_dn=#{@base_dn.inspect} encrypted=#{@encrypted} verify_cert=#{@verify_cert} bind_name=#{@bind_name.inspect}>"
      end
    end
  end
end
