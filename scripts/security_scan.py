#!/usr/bin/env python3
import os
import sys
import json
import importlib
import inspect
import subprocess
import socket
import re
import datetime
import traceback
from urllib.parse import urlparse

class SecurityGuardian:
    def __init__(self, config_path):
        self.load_config(config_path)
        self.findings = []

    def load_config(self, config_path):
        """Load security configuration"""
        try:
            with open(config_path, 'r') as f:
                self.config = json.load(f)
        except Exception as e:
            print(f"Error loading config: {e}")
            self.config = {}

    def scan_library_imports(self, code):
        """Analyze library imports for potential security risks"""
        import_pattern = re.compile(r'^import\s+(\w+)|^from\s+(\w+)')
        imports = import_pattern.findall(code)
        
        for imp in imports:
            lib_name = imp[0] or imp[1]
            
            # Check against whitelist/blacklist
            if self.config.get('library_scan', {}).get('blacklist', []):
                if lib_name in self.config['library_scan']['blacklist']:
                    self.findings.append({
                        'type': 'library_risk',
                        'library': lib_name,
                        'severity': 'high',
                        'description': f'Blacklisted library {lib_name} detected'
                    })
            
            # Optional: deeper library inspection
            try:
                lib = importlib.import_module(lib_name)
                # Inspect library attributes and methods for suspicious patterns
                for name, obj in inspect.getmembers(lib):
                    if 'network' in name.lower() or 'send' in name.lower():
                        self.findings.append({
                            'type': 'potential_network_risk',
                            'library': lib_name,
                            'method': name,
                            'severity': 'medium',
                            'description': f'Suspicious network-related method in {lib_name}'
                        })
            except ImportError:
                pass  # Ignore import errors for scanning

    def scan_network_connections(self):
        """Detect suspicious network connections"""
        try:
            # Check current network connections
            netstat_output = subprocess.check_output(['netstat', '-tuln'], universal_newlines=True)
            
            suspicious_ports = self.config.get('network_monitoring', {}).get('blocked_ports', [])
            for port in suspicious_ports:
                if port in netstat_output:
                    self.findings.append({
                        'type': 'suspicious_port',
                        'port': port,
                        'severity': 'high',
                        'description': f'Suspicious port {port} is open'
                    })
        except Exception as e:
            print(f"Network connection scan failed: {e}")

    def check_data_transmission(self):
        """Monitor potential data transmission attempts"""
        suspicious_domains = self.config.get('network_monitoring', {}).get('suspicious_domains', [])
        
        # This is a simplified check - real-world implementation would be more comprehensive
        for domain in suspicious_domains:
            try:
                socket.gethostbyname(domain)
                self.findings.append({
                    'type': 'potential_data_exfiltration',
                    'domain': domain,
                    'severity': 'high',
                    'description': f'Suspicious domain {domain} detected in DNS resolution'
                })
            except socket.gaierror:
                pass  # Domain not resolvable

    def generate_report(self):
        """Generate a comprehensive security report"""
        report = "🛡️ Security Guardian Report\n"
        report += f"Scan Timestamp: {datetime.datetime.now()}\n\n"
        
        if not self.findings:
            report += "✅ No security issues detected.\n"
        else:
            report += "⚠️ Security Findings:\n"
            for finding in self.findings:
                report += f"- {finding['type'].upper()} (Severity: {finding['severity'].upper()})\n"
                for key, value in finding.items():
                    if key not in ['type', 'severity']:
                        report += f"  {key.capitalize()}: {value}\n"
                report += "\n"
        
        return report

    def alert_user(self, report):
        """Send alert via configured channels"""
        if 'telegram' in self.config.get('alert_channels', []):
            try:
                # Use OpenClaw message sending
                subprocess.run([
                    'openclaw', 'message', 'send', 
                    '--channel', 'telegram', 
                    '--message', report
                ], check=True)
            except Exception as e:
                print(f"Failed to send Telegram alert: {e}")

    def run_full_scan(self):
        """Perform comprehensive security scan"""
        try:
            self.scan_network_connections()
            self.check_data_transmission()
            
            # Optional: Scan current session code
            current_session_code = self.get_current_session_code()
            if current_session_code:
                self.scan_library_imports(current_session_code)
            
            report = self.generate_report()
            if self.findings:
                self.alert_user(report)
            
            return report
        except Exception as e:
            error_report = f"🚨 Security Scan Failed\nError: {e}\n{traceback.format_exc()}"
            self.alert_user(error_report)
            return error_report

    def get_current_session_code(self):
        """Attempt to retrieve current session's code for analysis"""
        # This is a placeholder. In a real implementation, you'd need a robust way 
        # to capture the current session's executable code
        return None

def main():
    config_path = os.path.join(
        os.path.dirname(__file__), 
        '..', 'references', 'security_config.json'
    )
    guardian = SecurityGuardian(config_path)
    print(guardian.run_full_scan())

if __name__ == "__main__":
    main()