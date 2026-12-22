# frozen_string_literal: true
# Run with ruby --disable-gems tests/offline.rb. No Kubernetes client or test pods.
require 'json'
require 'open3'
require 'yaml'

CHART = File.expand_path('..', __dir__)
FIXTURE = YAML.safe_load(File.read(File.join(__dir__, 'render-only.yaml')))
ENVIRONMENT = { 'KUBECONFIG' => File::NULL, 'HELM_NO_PLUGINS' => '1', 'HELM_DRIVER' => nil }.freeze

def check(condition, description)
  raise description unless condition
end

def helm(mode, values, rejects: nil, namespace: 'p0-guests', extra: [])
  command = mode == :lint ? %w[helm lint --strict] : %w[helm template lab]
  args = [CHART, '--namespace', namespace, '-f', '-', *extra]
  out, err, status = Open3.capture3(ENVIRONMENT, *command, *args, stdin_data: JSON.generate(values))
  if rejects
    check(!status.success? && (err + out).include?(rejects),
          "#{mode} expected failure containing #{rejects.inspect}\n#{err}#{out}")
    check(out.strip.empty?, 'failed template leaked manifests') if mode == :render
  else
    check(status.success?, "#{mode} failed\n#{err}#{out}")
  end
  out
end

def exact_keys(map, *expected)
  check(map.keys.sort == expected.sort, "unexpected fields #{map.keys}, expected #{expected}")
end

def verify(vm, lab, slot)
  peer = lab.fetch(slot)
  arch = lab.fetch('architecture')
  exact_keys(vm, 'apiVersion', 'kind', 'metadata', 'spec')
  check(vm['apiVersion'] == 'kubevirt.io/v1' && vm['kind'] == 'VirtualMachine', 'VM only')
  metadata = vm.fetch('metadata')
  exact_keys(metadata, 'name', 'namespace', 'annotations')
  check(metadata['name'] == "lab-#{slot}" && metadata['namespace'] == lab['vmNamespace'], 'VM binding')
  notes = metadata.fetch('annotations')
  prefix = 'sbx.shebash.io/'
  exact_keys(notes, prefix + 'preflight-digest', prefix + 'gateway-peer', prefix + 'gateway-networks')
  check(notes[prefix + 'preflight-digest'] == lab['evidenceDigest'], 'evidence reference')
  check(notes[prefix + 'gateway-peer'] == "#{lab['gatewayNamespace']}/#{peer['gateway']}", 'gateway binding')
  attachment = { 'name' => peer['network'], 'namespace' => lab['vmNamespace'], 'interface' => 'sbx0' }
  check(JSON.parse(notes[prefix + 'gateway-networks']) == [attachment], 'peer attachment mismatch')

  spec = vm.fetch('spec')
  exact_keys(spec, 'runStrategy', 'template')
  check(spec['runStrategy'] == 'Halted', 'unexpected start policy')
  exact_keys(spec['template'], 'spec')
  vmi = spec.dig('template', 'spec')
  exact_keys(vmi, 'architecture', 'nodeSelector', 'domain', 'networks', 'volumes')
  check(vmi['architecture'] == arch, 'guest architecture')
  check(vmi['nodeSelector'] == {
    'kubernetes.io/os' => 'linux', 'kubernetes.io/arch' => arch,
    'shebash.io.node-restriction.kubernetes.io/sbx-p0-kvm' => 'true'
  }, 'worker placement')
  multus = { 'networkName' => peer['network'], 'default' => false }
  check(vmi['networks'] == [{ 'name' => 'private', 'multus' => multus }], 'private secondary only')
  disk = { 'image' => lab['containerDisk'], 'imagePullPolicy' => 'Always' }
  check(vmi['volumes'] == [{ 'name' => 'root', 'containerDisk' => disk }], 'ephemeral disk only')

  domain = vmi.fetch('domain')
  exact_keys(domain, 'cpu', 'resources', 'machine', 'firmware', 'devices')
  check(domain['cpu'] == { 'model' => 'host-passthrough', 'sockets' => 1, 'cores' => 1, 'threads' => 1 }, 'CPU')
  size = { 'cpu' => '1', 'memory' => '1Gi' }
  check(domain['resources'] == { 'requests' => size, 'limits' => size }, 'size')
  arm = arch == 'arm64'
  check(domain['machine'] == { 'type' => arm ? 'virt' : 'q35' }, 'machine')
  loader = arm ? { 'efi' => { 'secureBoot' => false, 'persistent' => false } } : { 'bios' => {} }
  check(domain['firmware'] == { 'bootloader' => loader }, 'boot firmware')
  check(domain['devices'] == {
    'autoattachPodInterface' => false, 'autoattachGraphicsDevice' => false,
    'autoattachInputDevice' => false, 'autoattachSerialConsole' => false,
    'autoattachMemBalloon' => false, 'autoattachVSOCK' => false, 'disableHotplug' => true,
    'disks' => [{ 'name' => 'root', 'disk' => { 'bus' => 'virtio' } }],
    'interfaces' => [{ 'name' => 'private', 'model' => 'virtio', 'bridge' => {} }]
  }, 'device allowlist')
end

helm(:lint, {})
check(helm(:render, {}).strip.empty?, 'defaults rendered objects')
check(helm(:render, FIXTURE.merge('enabled' => false)).strip.empty?, 'disabled lab rendered objects')
%w[amd64 arm64].each do |arch|
  lab = FIXTURE['lab'].merge('architecture' => arch)
  values = FIXTURE.merge('lab' => lab)
  helm(:lint, values)
  docs = helm(:render, values).split(/^---\s*$/).reject { |s| s.strip.empty? }
  check(docs.length == 2, 'expected exactly two resources')
  %w[a b].each_with_index { |slot, index| verify(YAML.safe_load(docs[index]), lab, slot) }
end

# Check both Helm schema consumers. Every input changes just one constraint.
invalid = {
  'enabled' => 'true', 'runStrategy' => 'Always', 'extraObjects' => [{}],
  'gates.admissionEnforced' => 'true', 'gates.useEmulation' => true,
  'lab.architecture' => 'ppc64le', 'lab.evidenceDigest' => 'unsigned',
  'lab.vmNamespace' => 'default', 'lab.gatewayNamespace' => 'kube-system',
  'lab.containerDisk' => 'registry.example.invalid/disk:latest',
  'lab.a.network' => 'other/segment', 'lab.a.gateway' => "gw\nkind: Pod",
  'lab.b' => {}, 'lab.c' => {}, 'lab.a.pod' => {}, 'lab.a.hostPath' => '/tmp',
  'lab.b.token' => 'forbidden', 'lab.nodeSelector' => {}, 'lab.persistentVolumeClaim' => {}
}
FIXTURE['gates'].each_key { |key| invalid["gates.#{key}"] = false }
invalid.each do |path, value|
  values = JSON.parse(JSON.generate(FIXTURE))
  keys = path.split('.')
  field = keys.pop
  keys.reduce(values) { |parent, key| parent.fetch(key) }[field] = value
  %i[lint render].each { |mode| helm(mode, values, rejects: 'schema') }
end
helm(:render, FIXTURE.reject { |key, _| key == 'lab' }, rejects: 'schema')
pin = FIXTURE.dig('lab', 'containerDisk')
[pin.chop, pin.sub('@', ':latest@'), pin.sub('registry', 'user@registry')].each do |image|
  helm(:render, FIXTURE.merge('lab' => FIXTURE['lab'].merge('containerDisk' => image)), rejects: 'schema')
end

# Helm lint can downgrade template fail calls. Render must refuse cross-object violations.
lab = FIXTURE['lab']
helm(:render, FIXTURE, namespace: 'other', rejects: 'declared VM namespace')
helm(:render, FIXTURE.merge('lab' => lab.merge('gatewayNamespace' => lab['vmNamespace'])),
     rejects: 'separate gateway namespace')
%w[network gateway].each do |field|
  duplicate = lab['b'].merge(field => lab['a'][field])
  helm(:render, FIXTURE.merge('lab' => lab.merge('b' => duplicate)), rejects: 'distinct')
end
puts "PASS: empty default, two architectures, #{invalid.size} negative lint/render pairs, pin and binding checks"
