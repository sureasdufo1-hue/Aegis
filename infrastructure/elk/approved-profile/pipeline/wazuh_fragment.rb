# HASH_ONLY source projection; no raw text, usernames or free descriptions leave
# the existing Wazuh volume. This is not a DLP detector or a raw-archive manifest.
require 'json'
require 'digest'
require 'time'
require 'date'
require 'ipaddr'

class WazuhUniqueObject < Hash
  def []=(key, value)
    raise ArgumentError, 'JSON_DUPLICATE_KEY' if key?(key)
    super
  end
end

class WazuhAlertsFragment
  SOURCE = 'wazuh-manager-alerts'.freeze
  PROFILE_KEYS = %w[schema_version source_id source_binding_id provenance ingest_mode manager_names agent_names].sort.freeze
  ORIGINS = %w[LIVE_MEASURED HISTORICAL_MEASURED SYNTHETIC NOT_VERIFIED].freeze
  MODES = %w[ONLINE OFFLINE_REPLAY].freeze
  HASH = /\A[0-9a-f]{64}\z/
  NAME = /\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z/
  TIME = /\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)\z/
  LIMIT = 1024 * 1024 # Checked AFTER the file plugin has assembled a line.

  def initialize(profile, profile_sha256)
    valid = profile.is_a?(Hash) && profile.keys.sort == PROFILE_KEYS && profile['schema_version'].instance_of?(Integer) && profile['schema_version'] == 1 &&
      profile['source_id'] == SOURCE && profile['source_binding_id'].is_a?(String) &&
      /\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\z/.match?(profile['source_binding_id']) &&
      ORIGINS.include?(profile['provenance']) && MODES.include?(profile['ingest_mode']) && HASH.match?(profile_sha256.to_s) &&
      profile['manager_names'].is_a?(Array) && profile['manager_names'].length.between?(1, 16) &&
      profile['manager_names'].all? { |value| value.is_a?(String) && NAME.match?(value) } &&
      profile['agent_names'].is_a?(Hash) && profile['agent_names'].length.between?(1, 128) &&
      profile['agent_names'].all? { |key, value| /\A\d{1,8}\z/.match?(key) && value.is_a?(String) && NAME.match?(value) }
    raise ArgumentError, 'WAZUH_PROFILE_INVALID' unless valid
    @profile = JSON.parse(JSON.generate(profile))
    @profile_sha256 = profile_sha256
  end

  def self.raw_record(message)
    raise ArgumentError, 'WAZUH_SOURCE_BYTES_UNAVAILABLE' unless message.is_a?(String)
    message.encode(Encoding::ISO_8859_1).b + "\n".b
  end

  def timestamp(value)
    raise ArgumentError, 'SOURCE_TIMESTAMP_INVALID' unless value.is_a?(String) && TIME.match?(value)
    raise ArgumentError, 'SOURCE_TIMESTAMP_INVALID' unless value[11, 2].to_i <= 23 && value[14, 2].to_i <= 59 && value[17, 2].to_i <= 59
    DateTime.iso8601(value)
    Time.iso8601(value)
  end

  def base(raw, received)
    record_sha = Digest::SHA256.hexdigest(raw)
    {
      '@timestamp' => received.utc.iso8601(9),
      'event' => {'id' => Digest::SHA256.hexdigest("WAZUH_FRAGMENT_V1\0".b + @profile['source_binding_id'].b + "\0".b + raw),
        'module' => 'wazuh', 'dataset' => 'wazuh.alert', 'kind' => 'alert', 'category' => ['intrusion_detection'],
        'ingested' => received.utc.iso8601(9)},
      'aegis' => {'source_id' => SOURCE, 'source_binding_id' => @profile['source_binding_id'],
        'provenance' => @profile['provenance'], 'ingest_mode' => @profile['ingest_mode'],
        'profile_sha256' => @profile_sha256, 'source_record_sha256' => record_sha, 'source_record_bytes' => raw.bytesize,
        'source_framing' => 'LF_COMPLETE_RECORD_NATIVE_NOT_VERIFIED', 'raw_storage_policy' => 'HASH_ONLY',
        'contract' => 'WAZUH_ALERT_METADATA_FRAGMENT_V1', 'unified_event' => false, 'source_review' => 'NOT_VERIFIED',
        'counts_as_accepted_alert' => false, 'incident_verdict' => 'UNRESOLVED'}
    }
  end

  def error(body, code)
    body['event']['dataset'] = 'wazuh.ingest_error'
    body['event']['kind'] = 'pipeline_error'
    body['event']['category'] = ['configuration']
    body['aegis']['error_codes'] = [code]
    body['aegis']['timestamp_role'] = 'RECEIVER_TIME_SOURCE_NOT_ACCEPTED'
    body['@metadata'] = {'wazuh_route' => 'INGEST_ERROR'}
    body
  end

  def address(data, keys)
    values = keys.map { |key| data[key] }.reject(&:nil?).uniq
    raise ArgumentError, 'SOURCE_ADDRESS_CONFLICT' if values.length > 1
    return nil if values.empty?
    value = values.first
    raise ArgumentError, 'SOURCE_ADDRESS_INVALID' unless value.is_a?(String) && !value.include?('/') && IPAddr.new(value).to_s == value
    value
  end

  def project(raw, received_at)
    received = timestamp(received_at)
    body = base(raw, received)
    return error(body, 'SOURCE_RECORD_TOO_LARGE') if raw.bytesize > LIMIT
    text = raw.dup.force_encoding(Encoding::UTF_8)
    return error(body, 'SOURCE_UTF8_INVALID') unless text.valid_encoding?
    begin
      source = JSON.parse(text, object_class: WazuhUniqueObject, max_nesting: 32, allow_nan: false)
    rescue JSON::ParserError, JSON::NestingError, ArgumentError
      return error(body, 'SOURCE_JSON_INVALID')
    end
    return error(body, 'SOURCE_OBJECT_REQUIRED') unless source.is_a?(Hash)
    begin
      time = timestamp(source['timestamp'])
      return error(body, 'ONLINE_SOURCE_TIME_OUTSIDE_600_SECONDS') if @profile['ingest_mode'] == 'ONLINE' && (time - received).abs > 600
      rule = source['rule']
      raise ArgumentError, 'SOURCE_RULE_INVALID' unless rule.is_a?(Hash) && rule['level'].instance_of?(Integer) &&
        rule['level'].between?(0, 16) && rule['id'].is_a?(String) && /\A\d{1,10}\z/.match?(rule['id'])
      native = {'timestamp' => source['timestamp'], 'rule' => {'level' => rule['level']}}
      if source.key?('agent')
        agent = source['agent']
        raise ArgumentError, 'SOURCE_AGENT_BINDING_UNAVAILABLE' unless agent.is_a?(Hash) && @profile['agent_names'].key?(agent['id'])
        selected = {'id' => agent['id']}
        if agent.key?('name')
          raise ArgumentError, 'SOURCE_AGENT_BINDING_UNAVAILABLE' unless @profile['agent_names'][agent['id']] == agent['name']
          selected['name'] = agent['name']
        end
        selected['ip'] = address(agent, ['ip']) if agent['ip']
        native['agent'] = selected
      end
      if source.key?('manager')
        manager = source['manager']
        raise ArgumentError, 'SOURCE_MANAGER_BINDING_UNAVAILABLE' unless manager.is_a?(Hash) && @profile['manager_names'].include?(manager['name'])
        native['manager'] = {'name' => manager['name']}
      end
      data = source['data'].is_a?(Hash) ? source['data'] : {}
      network = {}
      [['source', %w[srcip src_ip], %w[srcport src_port]], ['destination', %w[dstip dst_ip dest_ip], %w[dstport dst_port dest_port]]].each do |side, ips, ports|
        ip = address(data, ips)
        values = ports.map { |key| data[key] }.reject(&:nil?).uniq
        raise ArgumentError, 'SOURCE_PORT_CONFLICT' if values.length > 1
        value = values.first
        # Non-integer source ports are omitted, never coerced into source facts.
        port = value.instance_of?(Integer) && value.between?(0, 65535) ? value : nil
        body['aegis']['omitted_fields'] ||= [] unless value.nil? || !port.nil?
        body['aegis']['omitted_fields'] << "#{side}.port" unless value.nil? || !port.nil?
        network[side] = {}
        network[side]['ip'] = ip unless ip.nil?
        network[side]['port'] = port unless port.nil?
      end
      body['@timestamp'] = time.utc.iso8601(9)
      body['wazuh'] = native
      body['rule'] = {'id' => rule['id']}
      network.each { |key, value| body[key] = value unless value.empty? }
      body['aegis']['timestamp_role'] = 'WAZUH_MANAGER_ALERT_TIMESTAMP'
      body['@metadata'] = {'wazuh_route' => 'ALERT_METADATA'}
      body
    rescue ArgumentError => failure
      allowed = %w[SOURCE_TIMESTAMP_INVALID SOURCE_RULE_INVALID SOURCE_AGENT_BINDING_UNAVAILABLE SOURCE_MANAGER_BINDING_UNAVAILABLE SOURCE_ADDRESS_CONFLICT SOURCE_ADDRESS_INVALID SOURCE_PORT_CONFLICT]
      error(body, allowed.include?(failure.message) ? failure.message : 'SOURCE_METADATA_INVALID')
    end
  rescue StandardError
    raise ArgumentError, 'WAZUH_PROJECTION_UNAVAILABLE' unless body
    error(body, 'PROJECTION_UNAVAILABLE')
  end
end

def register(params)
  path = '/run/secrets/wazuh_ingest_profile.json'
  info = File.lstat(path)
  raise ArgumentError, 'WAZUH_PROFILE_INVALID' unless info.file? && !info.symlink? && info.size.between?(1, 65536)
  raw = File.binread(path, 65537)
  expected = params['expected_profile_sha256']
  raise ArgumentError, 'WAZUH_PROFILE_INVALID' unless WazuhAlertsFragment::HASH.match?(expected.to_s) && Digest::SHA256.hexdigest(raw) == expected
  profile = JSON.parse(raw, object_class: WazuhUniqueObject, max_nesting: 8, allow_nan: false)
  @wazuh_fragment = WazuhAlertsFragment.new(profile, expected)
rescue StandardError
  raise ArgumentError, 'WAZUH_PROFILE_INVALID'
end

def filter(event)
  # A new event excludes message/path/host/tags and every source-controlled root.
  raw = WazuhAlertsFragment.raw_record(event.get('message'))
  body = @wazuh_fragment.project(raw, event.get('@timestamp').to_s)
  time = body.delete('@timestamp')
  selected = LogStash::Event.new(body)
  selected.remove('@version')
  selected.set('@timestamp', LogStash::Timestamp.new(Time.iso8601(time)))
  [selected]
rescue StandardError
  # Never let an exception reflect or export the uninspected original event.
  # This fail-closed loss is visible in the named plugin's event counters; it is
  # not a successfully indexed source record or an accepted security alert.
  []
end
