# Author: Tariq Hussain
# ISO/IEC 27001:2022 Annex A executable controls

control 'a-8-15-auditd' do
  impact 0.8
  title 'Security event logging is active (A.8.15)'
  tag iso27001: 'A.8.15'

  describe service('auditd') do
    it { should be_enabled }
    it { should be_running }
  end

  describe command('auditctl -l') do
    its('stdout') do
      should match %r{-w\s+/etc/shadow\s+-p\s+wa\s+(?:-k\s+|key=)identity(?:\s|$)}
    end

    its('stdout') do
      should match %r{-w\s+/etc/sudoers\s+-p\s+wa\s+(?:-k\s+|key=)privileged(?:\s|$)}
    end
  end
end

control 'a-8-5-ssh' do
  impact 1.0
  title 'SSH secure authentication settings (A.8.5)'
  tag iso27001: 'A.8.5'

  sshd = command('sshd -T').stdout

  describe 'sshd effective configuration' do
    subject { sshd }
    it { should match(/^permitrootlogin no$/) }
    it { should match(/^x11forwarding no$/) }
  end

  describe 'MaxAuthTries' do
    subject do
      value = sshd[/^maxauthtries (\d+)$/, 1]
      value ? value.to_i : 999
    end
    it { should be <= 4 }
  end
end

control 'a-8-5-pwquality' do
  impact 0.6
  title 'Password complexity (A.8.5)'
  tag iso27001: 'A.8.5'

  describe parse_config_file('/etc/security/pwquality.conf') do
    its('minlen.to_i') { should be >= 14 }
  end
end

control 'a-8-20-sysctl' do
  impact 0.5
  title 'Kernel network hardening (A.8.20)'
  tag iso27001: 'A.8.20'

  describe kernel_parameter('net.ipv4.conf.all.accept_redirects') do
    its('value') { should eq 0 }
  end

  describe kernel_parameter('net.ipv4.tcp_syncookies') do
    its('value') { should eq 1 }
  end
end

control 'a-8-8-autoupdate' do
  impact 0.7
  title 'Automatic security updates (A.8.8)'
  tag iso27001: 'A.8.8'

  describe package('unattended-upgrades') do
    it { should be_installed }
  end

  describe file('/etc/apt/apt.conf.d/20auto-upgrades') do
    its('content') do
      should match(/Unattended-Upgrade "1"/)
    end
  end
end
