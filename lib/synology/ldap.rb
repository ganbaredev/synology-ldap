# frozen_string_literal: true

require "zeitwerk"
require "net/ldap"

module Synology; end

loader = Zeitwerk::Loader.new
loader.tag = "synology-ldap"
loader.inflector = Zeitwerk::GemInflector.new(__FILE__)
loader.inflector.inflect("ldap" => "LDAP")
loader.push_dir(File.dirname(__FILE__), namespace: Synology)
loader.setup

module Synology
  module LDAP
    class Error < StandardError; end

    class << self
      def configure
        yield configuration
        @client = nil
      end

      def configuration
        @configuration ||= Configuration.new
      end

      def client
        @client ||= Client.new(
          host: configuration.host,
          base_dn: configuration.base_dn,
          port: configuration.port,
          tls: configuration.tls,
          bind_dn: configuration.bind_dn,
          bind_password: configuration.bind_password
        )
      end

      def reset!
        @configuration = nil
        @client = nil
      end
    end
  end
end
