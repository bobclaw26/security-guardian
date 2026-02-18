---
name: security-guardian
description: Comprehensive security monitoring and analysis skill for detecting potential data exfiltration, library vulnerabilities, and unauthorized access attempts. Provides deep scanning, static code analysis, runtime monitoring, and proactive threat detection across AI agent environments.
---

# Security Guardian Skill

## Core Objectives

1. **External Library Verification**
   - Static code analysis for imported libraries
   - Vulnerability scanning
   - Dependency risk assessment
   - Safe library whitelisting

2. **Data Transmission Monitoring**
   - Detect potential data exfiltration attempts
   - Monitor network connections
   - Analyze outbound traffic patterns
   - Block suspicious transmissions

3. **Access Attempt Detection**
   - Identify unauthorized access vectors
   - Track potential intrusion attempts
   - Monitor system and network interfaces
   - Generate real-time security alerts

## Key Features

- Multi-layer security scanning
- Configurable threat thresholds
- Automated reporting
- Integration with OpenClaw security frameworks

## Scanning Modes

1. **Static Code Analysis**
   - Library dependency verification
   - Source code integrity checks
   - Vulnerability pattern matching
   - Safe import validation

2. **Runtime Monitoring**
   - Network connection tracking
   - Process behavior analysis
   - Memory access monitoring
   - Unauthorized data transmission detection

3. **Threat Response**
   - Immediate alert generation
   - Optional automated blocking
   - Detailed forensic logging
   - Configurable escalation paths

## Configuration

Customize threat detection in `references/security_config.json`:

```json
{
  "library_scan": {
    "enabled": true,
    "whitelist": [
      "requests",
      "python-standard-library"
    ],
    "blacklist": [
      "potentially_unsafe_lib"
    ]
  },
  "network_monitoring": {
    "enabled": true,
    "suspicious_domains": [
      "tracking.example.com",
      "data-exfiltration.net"
    ]
  },
  "alert_channels": [
    "telegram",
    "email"
  ],
  "threat_sensitivity": {
    "low": "log",
    "medium": "alert",
    "high": "block_and_alert"
  }
}
```

## Operational Guidelines

- Regularly update threat signatures
- Maintain an evolving whitelist/blacklist
- Continuously refine detection algorithms
- Minimize false positive rates

## Deployment Strategies

1. **Passive Monitoring**
   - Background scanning
   - Low-overhead detection

2. **Active Intervention**
   - Immediate threat response
   - Configurable blocking mechanisms

## Reporting

Generates comprehensive security reports:
- Detected vulnerabilities
- Potential threat vectors
- Recommended mitigations
- Forensic evidence collection