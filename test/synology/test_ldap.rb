# frozen_string_literal: true

require "test_helper"

class TestVersion < Minitest::Test
  def test_version_is_defined
    refute_nil Synology::LDAP::VERSION
  end
end

class TestConfiguration < Minitest::Test
  def setup
    Synology::LDAP.reset!
  end

  def test_defaults
    config = Synology::LDAP::Configuration.new
    assert_equal 389, config.port
    assert_equal false, config.encrypted
  end

  def test_encrypted_true_sets_port_to_636
    config = Synology::LDAP::Configuration.new
    config.encrypted = true
    assert_equal 636, config.port
    assert_equal true, config.encrypted
  end

  def test_explicit_port_not_overridden_when_encrypted
    config = Synology::LDAP::Configuration.new
    config.port = 1389
    config.encrypted = true
    assert_equal 1389, config.port
  end

  def test_configure_block_sets_configuration
    Synology::LDAP.configure do |c|
      c.host = "nas.local"
      c.base_dn = "dc=synology,dc=local"
    end
    assert_equal "nas.local", Synology::LDAP.configuration.host
    assert_equal "dc=synology,dc=local", Synology::LDAP.configuration.base_dn
  end

  def test_configure_resets_client
    Synology::LDAP.configure do |c|
      c.host = "nas1.local"
      c.base_dn = "dc=a,dc=local"
    end
    _first_client = Synology::LDAP.client
    Synology::LDAP.configure do |c|
      c.host = "nas2.local"
      c.base_dn = "dc=b,dc=local"
    end
    assert_equal "nas2.local", Synology::LDAP.configuration.host
  end
end

class TestClient < Minitest::Test
  FakeResult = Struct.new(:code, :message)

  class FakeLDAP
    attr_reader :last_search_args

    def initialize(entries: [], code: 0, message: "Success")
      @entries = entries
      @code = code
      @message = message
    end

    def search(**args)
      @last_search_args = args
      @entries.each { |e| yield e }
    end

    def get_operation_result
      FakeResult.new(@code, @message)
    end
  end

  def setup
    # port 1 on localhost fails instantly if a guard is missing and a real connection is attempted
    @client = Synology::LDAP::Client.new(host: "127.0.0.1", port: 1, base_dn: "dc=synology,dc=local")
  end

  def test_port_defaults_to_389
    client = Synology::LDAP::Client.new(host: "nas.local", base_dn: "dc=synology,dc=local")
    assert_includes client.inspect, "port=389"
  end

  def test_port_defaults_to_636_when_encrypted
    client = Synology::LDAP::Client.new(host: "nas.local", base_dn: "dc=synology,dc=local", encrypted: true)
    assert_includes client.inspect, "port=636"
  end

  def test_explicit_port_not_overridden_when_encrypted
    client = Synology::LDAP::Client.new(host: "nas.local", base_dn: "dc=synology,dc=local", port: 1636, encrypted: true)
    assert_includes client.inspect, "port=1636"
  end

  def test_authenticate_returns_nil_for_empty_password
    assert_nil @client.authenticate("alice", "")
  end

  def test_authenticate_returns_nil_for_nil_password
    assert_nil @client.authenticate("alice", nil)
  end

  def test_authenticate_returns_nil_for_empty_name
    assert_nil @client.authenticate("", "secret")
  end

  def test_change_password_returns_false_for_empty_old_password
    assert_equal false, @client.change_password("alice", "", "new")
  end

  def test_change_password_returns_false_for_nil_old_password
    assert_equal false, @client.change_password("alice", nil, "new")
  end

  def test_change_password_returns_false_for_empty_new_password
    assert_equal false, @client.change_password("alice", "old", "")
  end

  def test_search_raises_on_failure_result
    fake = FakeLDAP.new(code: 4, message: "Size Limit Exceeded")
    @client.stub(:build_ldap, fake) do
      error = assert_raises(Synology::LDAP::Error) { @client.find_user("alice") }
      assert_match(/Size Limit Exceeded/, error.message)
    end
  end

  def test_search_raises_on_failed_service_bind
    fake = FakeLDAP.new(code: 49, message: "Invalid Credentials")
    @client.stub(:build_ldap, fake) do
      assert_raises(Synology::LDAP::Error) { @client.all_users }
    end
  end

  def test_search_returns_entries_on_success
    entry = Net::LDAP::Entry.new("uid=alice,cn=users,dc=synology,dc=local")
    entry["uid"] = ["alice"]
    fake = FakeLDAP.new(entries: [entry])
    @client.stub(:build_ldap, fake) do
      user = @client.find_user("alice")
      assert_equal "alice", user.name
    end
  end

  def test_find_user_escapes_filter_metacharacters
    fake = FakeLDAP.new
    @client.stub(:build_ldap, fake) do
      @client.find_user("*")
    end
    assert_includes fake.last_search_args[:filter].to_s, '(uid=\2A)'
  end

  def test_find_group_escapes_filter_metacharacters
    fake = FakeLDAP.new
    @client.stub(:build_ldap, fake) do
      @client.find_group("*")
    end
    assert_includes fake.last_search_args[:filter].to_s, '(cn=\2A)'
  end

  def test_find_by_keeps_wildcard_support
    fake = FakeLDAP.new
    @client.stub(:build_ldap, fake) do
      @client.find_user_by("mail" => "*@example.com")
    end
    assert_includes fake.last_search_args[:filter].to_s, "(mail=*@example.com)"
  end

  def test_user_queries_are_constrained_to_posix_accounts
    fake = FakeLDAP.new
    @client.stub(:build_ldap, fake) do
      @client.find_user_by("name" => "*")
    end
    assert_equal "(&(objectClass=posixAccount)(name=*))", fake.last_search_args[:filter].to_s
  end

  def test_group_queries_are_constrained_to_posix_groups
    fake = FakeLDAP.new
    @client.stub(:build_ldap, fake) do
      @client.groups_for_user("alice")
    end
    assert_equal "(&(objectClass=posixGroup)(memberUid=alice))", fake.last_search_args[:filter].to_s
  end

  def test_user_dn_escapes_dn_special_characters
    dn = @client.send(:user_dn, "evil,cn=admins")
    assert_equal 'uid=evil\,cn=admins,cn=users,dc=synology,dc=local', dn
  end

  def test_active_and_deactivated_users_partition_all_users
    future = (Time.now.to_i / 86400 + 30).to_s
    entries = [
      user_entry("alice", "-1"),        # never expires
      user_entry("bob", future),        # future expiry — still active
      user_entry("carol", "1"),         # deactivated in Synology UI
      user_entry("dave", "10000"),      # expiry date long past
      user_entry("erin", nil)           # no shadowExpire attribute
    ]
    fake = FakeLDAP.new(entries: entries)
    @client.stub(:build_ldap, fake) do
      assert_equal %w[alice bob erin], @client.active_users.map(&:name)
      assert_equal %w[carol dave], @client.deactivated_users.map(&:name)
    end
  end

  private

  def user_entry(uid, shadow_expire)
    entry = Net::LDAP::Entry.new("uid=#{uid},cn=users,dc=synology,dc=local")
    entry["uid"] = [uid]
    entry["shadowExpire"] = [shadow_expire] if shadow_expire
    entry
  end
end

class TestConfigurationInspect < Minitest::Test
  def test_inspect_does_not_expose_bind_password
    config = Synology::LDAP::Configuration.new
    config.host = "nas.local"
    config.bind_name = "service"
    config.bind_password = "s3cret"
    refute_includes config.inspect, "s3cret"
    assert_includes config.inspect, "nas.local"
  end
end

class TestUser < Minitest::Test
  def setup
    @ldap_attrs = {
      "dn" => ["uid=alice,cn=users,dc=synology,dc=local"],
      "entryuuid" => ["550e8400-e29b-41d4-a716-446655440000"],
      "uid" => ["alice"],
      "mail" => ["alice@example.com"],
      "gecos" => ["Alice Smith"],
      "title" => ["Engineer"],
      "departmentnumber" => ["Engineering"],
      "telephonenumber" => ["555-1234"],
      "shadowexpire" => ["-1"],
      "apple-birthday" => ["19900315000000Z"],
      "pwdchangedtime" => ["20230101120000Z"],
      "createtimestamp" => ["20200601000000Z"],
      "modifytimestamp" => ["20230101120000Z"]
    }
    @user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs, client: nil)
  end

  def test_uuid_returns_string
    assert_equal "550e8400-e29b-41d4-a716-446655440000", @user.uuid
  end

  def test_name
    assert_equal "alice", @user.name
  end

  def test_email
    assert_equal "alice@example.com", @user.email
  end

  def test_description
    assert_equal "Alice Smith", @user.description
  end

  def test_dn
    assert_equal "uid=alice,cn=users,dc=synology,dc=local", @user.dn
  end

  def test_title
    assert_equal "Engineer", @user.title
  end

  def test_department
    assert_equal "Engineering", @user.department
  end

  def test_work_phone
    assert_equal "555-1234", @user.work_phone
  end

  def test_deactivated_false_when_shadowexpire_is_minus_one
    assert_equal false, @user.deactivated?
  end

  def test_deactivated_false_when_shadowexpire_absent
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.except("shadowexpire"), client: nil)
    assert_equal false, user.deactivated?
  end

  def test_deactivated_true_when_shadowexpire_is_1
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => ["1"]), client: nil)
    assert_equal true, user.deactivated?
  end

  def test_deactivated_true_when_shadowexpire_is_past_date
    past_days = (Time.now.to_i / 86400) - 1
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => [past_days.to_s]), client: nil)
    assert_equal true, user.deactivated?
  end

  def test_deactivated_false_when_shadowexpire_is_today
    today = (Time.now.to_i / 86400)
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => [today.to_s]), client: nil)
    assert_equal false, user.deactivated?
  end

  def test_deactivated_false_when_shadowexpire_is_future_date
    future_days = (Time.now.to_i / 86400) + 30
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => [future_days.to_s]), client: nil)
    assert_equal false, user.deactivated?
  end

  def test_deactivates_after_returns_nil_when_not_set
    assert_nil @user.deactivates_after
  end

  def test_deactivates_after_returns_nil_for_immediate_deactivation
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => ["1"]), client: nil)
    assert_nil user.deactivates_after
  end

  def test_deactivates_after_returns_date_for_past_expiry
    past_days = (Time.now.to_i / 86400) - 10
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => [past_days.to_s]), client: nil)
    assert_equal Date.new(1970, 1, 1) + past_days, user.deactivates_after
  end

  def test_deactivates_after_returns_date_for_future_expiry
    future_days = (Time.now.to_i / 86400) + 30
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge("shadowexpire" => [future_days.to_s]), client: nil)
    assert_equal Date.new(1970, 1, 1) + future_days, user.deactivates_after
  end

  def test_birthday_parses_to_date
    assert_equal Date.new(1990, 3, 15), @user.birthday
  end

  def test_password_changed_at_parses_to_utc_time
    assert_equal Time.utc(2023, 1, 1, 12, 0, 0), @user.password_changed_at
  end

  def test_created_at_parses_to_utc_time
    assert_equal Time.utc(2020, 6, 1, 0, 0, 0), @user.created_at
  end

  def test_updated_at_parses_to_utc_time
    assert_equal Time.utc(2023, 1, 1, 12, 0, 0), @user.updated_at
  end

  def test_instance_change_password_returns_false_on_failure
    mock_client = Minitest::Mock.new
    mock_client.expect(:change_password, false, ["alice", "old", "new"])
    @user.instance_variable_set(:@client, mock_client)
    assert_equal false, @user.change_password!("old", "new")
    mock_client.verify
  end

  def test_instance_change_password_reloads_and_returns_self_on_success
    fresh_attrs = @ldap_attrs.merge("pwdchangedtime" => ["20260101000000Z"])
    fresh_user = Synology::LDAP::User.new(ldap_attrs: fresh_attrs, client: nil)
    mock_client = Minitest::Mock.new
    mock_client.expect(:change_password, true, ["alice", "old", "new"])
    mock_client.expect(:find_user, fresh_user, ["alice"])
    @user.instance_variable_set(:@client, mock_client)
    result = @user.change_password!("old", "new")
    assert_same @user, result
    assert_equal Time.utc(2026, 1, 1, 0, 0, 0), @user.password_changed_at
    mock_client.verify
  end

  def test_reload_updates_ldap_attrs
    fresh_attrs = @ldap_attrs.merge("mail" => ["newalice@example.com"])
    fresh_user = Synology::LDAP::User.new(ldap_attrs: fresh_attrs, client: nil)
    mock_client = Minitest::Mock.new
    mock_client.expect(:find_user, fresh_user, ["alice"])
    @user.instance_variable_set(:@client, mock_client)
    @user.reload!
    assert_equal "newalice@example.com", @user.email
    mock_client.verify
  end

  def test_reload_returns_self
    fresh_user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs, client: nil)
    mock_client = Minitest::Mock.new
    mock_client.expect(:find_user, fresh_user, ["alice"])
    @user.instance_variable_set(:@client, mock_client)
    assert_same @user, @user.reload!
    mock_client.verify
  end

  def test_group_names_extracts_cn_from_memberof
    user = Synology::LDAP::User.new(ldap_attrs: @ldap_attrs.merge(
      "memberof" => [
        "cn=admins,cn=groups,dc=synology,dc=local",
        "cn=developers,cn=groups,dc=synology,dc=local"
      ]
    ), client: nil)
    assert_equal ["admins", "developers"], user.group_names
  end

  def test_group_names_returns_empty_array_when_no_groups
    assert_equal [], @user.group_names
  end

  def test_missing_attribute_returns_nil
    assert_nil @user.mobile_phone
  end

  def test_ldap_attrs_exposes_raw_values
    assert_equal ["alice"], @user.ldap_attrs["uid"]
    assert_equal ["550e8400-e29b-41d4-a716-446655440000"], @user.ldap_attrs["entryuuid"]
  end

  def test_change_password_returns_false_when_old_password_wrong
    mock_client = Minitest::Mock.new
    mock_client.expect(:change_password, false, ["alice", "wrong", "new"])
    Synology::LDAP.instance_variable_set(:@client, mock_client)
    assert_equal false, Synology::LDAP::User.change_password("alice", "wrong", "new")
    mock_client.verify
  ensure
    Synology::LDAP.reset!
  end

  def test_change_password_returns_truthy_on_success
    mock_client = Minitest::Mock.new
    mock_client.expect(:change_password, true, ["alice", "old", "new"])
    Synology::LDAP.instance_variable_set(:@client, mock_client)
    assert Synology::LDAP::User.change_password("alice", "old", "new")
    mock_client.verify
  ensure
    Synology::LDAP.reset!
  end

  def test_authenticate_returns_nil_for_deactivated_user
    deactivated_attrs = @ldap_attrs.merge("shadowexpire" => ["1"])
    mock_client = Minitest::Mock.new
    mock_client.expect(:authenticate, Synology::LDAP::User.new(ldap_attrs: deactivated_attrs, client: nil), ["alice", "secret"])
    Synology::LDAP.instance_variable_set(:@client, mock_client)
    assert_nil Synology::LDAP::User.authenticate("alice", "secret")
    mock_client.verify
  ensure
    Synology::LDAP.reset!
  end

  def test_authenticate_returns_user_for_active_user
    mock_client = Minitest::Mock.new
    mock_client.expect(:authenticate, Synology::LDAP::User.new(ldap_attrs: @ldap_attrs, client: nil), ["alice", "secret"])
    Synology::LDAP.instance_variable_set(:@client, mock_client)
    refute_nil Synology::LDAP::User.authenticate("alice", "secret")
    mock_client.verify
  ensure
    Synology::LDAP.reset!
  end

  def test_attr_map_covers_all_find_by_keys
    Synology::LDAP::User::ATTR_MAP.each_key do |key|
      assert @user.respond_to?(key) || @user.respond_to?(:"#{key}?"),
        "Expected user to respond to #{key} or #{key}?"
    end
  end
end

class TestGroup < Minitest::Test
  def setup
    @ldap_attrs = {
      "dn" => ["cn=admins,cn=groups,dc=synology,dc=local"],
      "entryuuid" => ["660e8400-e29b-41d4-a716-446655440000"],
      "cn" => ["admins"],
      "description" => ["Administrators"],
      "memberuid" => ["alice", "bob"],
      "createtimestamp" => ["20200601000000Z"],
      "modifytimestamp" => ["20230101120000Z"]
    }
    @group = Synology::LDAP::Group.new(ldap_attrs: @ldap_attrs, client: nil)
  end

  def test_uuid_returns_string
    assert_equal "660e8400-e29b-41d4-a716-446655440000", @group.uuid
  end

  def test_created_at_parses_to_utc_time
    assert_equal Time.utc(2020, 6, 1, 0, 0, 0), @group.created_at
  end

  def test_updated_at_parses_to_utc_time
    assert_equal Time.utc(2023, 1, 1, 12, 0, 0), @group.updated_at
  end

  def test_name
    assert_equal "admins", @group.name
  end

  def test_description
    assert_equal "Administrators", @group.description
  end

  def test_dn
    assert_equal "cn=admins,cn=groups,dc=synology,dc=local", @group.dn
  end

  def test_ldap_attrs_exposes_raw_values
    assert_equal ["alice", "bob"], @group.ldap_attrs["memberuid"]
  end

  def test_members_fetches_all_in_one_query
    alice = Synology::LDAP::User.new(ldap_attrs: {"uid" => ["alice"]}, client: nil)
    bob = Synology::LDAP::User.new(ldap_attrs: {"uid" => ["bob"]}, client: nil)
    mock_client = Minitest::Mock.new
    mock_client.expect(:members_of_group, [alice, bob], [["alice", "bob"]])
    @group.instance_variable_set(:@client, mock_client)
    assert_equal [alice, bob], @group.members
    mock_client.verify
  end

  def test_reload_updates_ldap_attrs
    fresh_attrs = @ldap_attrs.merge("description" => ["Updated"])
    fresh_group = Synology::LDAP::Group.new(ldap_attrs: fresh_attrs, client: nil)
    mock_client = Minitest::Mock.new
    mock_client.expect(:find_group, fresh_group, ["admins"])
    @group.instance_variable_set(:@client, mock_client)
    @group.reload!
    assert_equal "Updated", @group.description
    mock_client.verify
  end

  def test_reload_returns_self
    fresh_group = Synology::LDAP::Group.new(ldap_attrs: @ldap_attrs, client: nil)
    mock_client = Minitest::Mock.new
    mock_client.expect(:find_group, fresh_group, ["admins"])
    @group.instance_variable_set(:@client, mock_client)
    assert_same @group, @group.reload!
    mock_client.verify
  end

  def test_subgroups_filters_group_dns
    ldap_attrs = @ldap_attrs.merge(
      "member" => [
        "uid=alice,cn=users,dc=synology,dc=local",
        "cn=developers,cn=groups,dc=synology,dc=local"
      ]
    )
    group = Synology::LDAP::Group.new(ldap_attrs: ldap_attrs, client: nil)

    mock_client = Minitest::Mock.new
    mock_client.expect(:find_group, nil, ["developers"])
    group.instance_variable_set(:@client, mock_client)

    group.subgroups
    mock_client.verify
  end

  def test_subgroup_names_extracts_cn_from_member_dns
    group = Synology::LDAP::Group.new(ldap_attrs: @ldap_attrs.merge(
      "member" => [
        "uid=alice,cn=users,dc=synology,dc=local",
        "cn=developers,cn=groups,dc=synology,dc=local"
      ]
    ), client: nil)
    assert_equal ["developers"], group.subgroup_names
  end

  def test_subgroup_names_returns_empty_array_when_no_subgroups
    assert_equal [], @group.subgroup_names
  end

  def test_parent_group_names_extracts_cn_from_memberof
    group = Synology::LDAP::Group.new(ldap_attrs: @ldap_attrs.merge(
      "memberof" => ["cn=staff,cn=groups,dc=synology,dc=local"]
    ), client: nil)
    assert_equal ["staff"], group.parent_group_names
  end

  def test_parent_group_names_returns_empty_array_when_no_parent_groups
    assert_equal [], @group.parent_group_names
  end

  def test_subgroups_skips_user_dns
    ldap_attrs = @ldap_attrs.merge(
      "member" => ["uid=alice,cn=users,dc=synology,dc=local"]
    )
    group = Synology::LDAP::Group.new(ldap_attrs: ldap_attrs, client: nil)
    assert_equal [], group.subgroups
  end
end

class TestUserAttrMap < Minitest::Test
  def test_uuid_maps_to_entryuuid
    assert_equal "entryUUID", Synology::LDAP::User::ATTR_MAP[:uuid]
  end

  def test_name_maps_to_uid
    assert_equal "uid", Synology::LDAP::User::ATTR_MAP[:name]
  end

  def test_email_maps_to_mail
    assert_equal "mail", Synology::LDAP::User::ATTR_MAP[:email]
  end

  def test_description_maps_to_gecos
    assert_equal "gecos", Synology::LDAP::User::ATTR_MAP[:description]
  end
end

class TestGroupAttrMap < Minitest::Test
  def test_uuid_maps_to_entryuuid
    assert_equal "entryUUID", Synology::LDAP::Group::ATTR_MAP[:uuid]
  end

  def test_name_maps_to_cn
    assert_equal "cn", Synology::LDAP::Group::ATTR_MAP[:name]
  end
end
