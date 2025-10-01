# GitHub Repository Güvenlik Analizi Aracı - PRD (Product Requirements Document)

## 1. GİRİŞ VE GENEL BAKIŞ

### 1.1 Ürün Vizyonu
Public GitHub repository linklerini analiz ederek kapsamlı güvenlik taraması yapan, geliştiricilere hızlı ve actionable güvenlik bulguları sunan modern bir platform.

### 1.2 Temel Özellikler
- Public GitHub repository analizi
- Multi-language güvenlik taraması (JavaScript/TypeScript, Python, Java, Go, C#, PHP, Ruby, Rust)
- SAST (Static Application Security Testing)
- SCA (Software Composition Analysis) - Bağımlılık güvenlik taraması
- Secrets detection - Hardcoded secret tespiti
- Container/Dockerfile güvenlik analizi
- IaC (Infrastructure as Code) güvenlik taraması
- Detaylı raporlama ve remediation önerileri

---

## 2. TEKNİK MİMARİ

### 2.1 GitHub API Kullanımı

**Önerilen Yaklaşım:**
- **Authentication:** GitHub Apps (15,000 request/saat Enterprise Cloud için)
- **API Seçimi:** GraphQL (complex queries) + REST (simple operations)
- **Rate Limit Management:** 
  - ETag-based conditional requests (304 response = rate limit yok)
  - Token bucket algorithm ile rate limiting
  - X-RateLimit-* header monitoring

**GitHub API Detayları:**
```
Unauthenticated: 60 req/saat
Personal Access Token: 5,000 req/saat  
GitHub Apps: 5,000 + 50/repo + 50/user (max 15,000 Enterprise)
```

**Repository Metadata Çekme:**
```graphql
query {
  repository(owner: "owner", name: "repo") {
    name
    defaultBranchRef {
      target {
        ... on Commit {
          history(first: 10) {
            edges {
              node { oid message }
            }
          }
        }
      }
    }
    languages(first: 10) {
      edges {
        node { name }
        size
      }
    }
  }
}
```

### 2.2 Backend Teknoloji Seçimi

**Öneri: Go (Golang) - Performance Priority**

**Karşılaştırma:**
| Kriter | Go | Node.js | Python | Java |
|--------|----|---------| -------|------|
| Request/sec | 2,897 | 2,200 | 700 | 1,800 |
| Memory (baseline) | 25MB | 120MB | 300MB | 200MB |
| GitHub API desteği | ✅ Excellent | ✅ Official Octokit | ✅ PyGithub | ✅ GitHub API |
| Security tool entegrasyonu | ✅ Native binaries | ✅ npm packages | ✅✅ Best | ✅ Maven/Gradle |
| Concurrency | ✅✅ Goroutines | ✅ Event-loop | ⚠️ GIL limitation | ✅ Threads |
| Deployment | ✅✅ Single binary | ⚠️ node_modules | ⚠️ Dependencies | ⚠️ JAR + JVM |

**Teknoloji Stack Önerisi:**
- **Primary: Go** - High performance, low memory, excellent concurrency
- **Alternative: Node.js** - Rapid development, JavaScript ecosystem
- **Security Tools: Python** - En iyi security tool desteği (Bandit, Safety, etc.)

**Go Libraries:**
- `google/go-github/v58` - GitHub API client
- `go-git/go-git` - Git operations
- `shurcooL/githubv4` - GraphQL support

### 2.3 Repository Klonlama Stratejisi

**Önerilen Yaklaşım: Shallow Clone**

```bash
# Recommended approach
git clone --depth 1 --single-branch --branch main --no-local <repo-url>

# Performance impact:
# Full clone: 4 min 24 sec (677 MB)
# Shallow clone: 29.5 sec
# Savings: ~90% time reduction
```

**Güvenlik Önlemleri (CVE-2024-32002, CVE-2024-32004, CVE-2024-32465):**
```bash
# SAFE cloning for untrusted repositories:
git clone --no-local --depth 1 --recurse-submodules=no <url>

# Container isolation:
docker run --rm --network=none \
  --security-opt=no-new-privileges \
  --read-only --tmpfs /tmp \
  alpine/git clone --depth 1 <url>
```

**Cleanup Strategy:**
```bash
# Immediate cleanup after scan
git clean -fdx
rm -rf .git/hooks/*
rm -rf .git
```

**Disk Space Yönetimi:**
- Working directory: 3× repository size
- Max repository size: 1-5 GB (configurable)
- Ephemeral storage, scan sonrası cleanup

### 2.4 Asenkron İşleme ve Queue Sistemleri

**Önerilen Queue: BullMQ (başlangıç) → RabbitMQ (scale)**

**Başlangıç (0-10K scans/day): BullMQ**
```javascript
const queue = new Queue('security-scans', {
  connection: redis,
  defaultJobOptions: {
    attempts: 3,
    backoff: { type: 'exponential', delay: 1000 },
    removeOnComplete: 1000,
    removeOnFail: 5000
  }
});
```

**Performans Karşılaştırması:**
| Queue | Throughput | Latency | Reliability | Kurulum |
|-------|-----------|---------|-------------|---------|
| BullMQ | 2,097 RPS | \u003c1ms | Good | Easy |
| RabbitMQ | 2,667 RPS | 0.13ms | Excellent | Medium |
| Redis | 2,097 RPS | \u003c1ms | Good | Easy |
| AWS SQS | Unlimited | 10-100ms | Excellent | Zero |

**Job Processing Pattern:**
```javascript
const worker = new Worker('security-scans', async (job) => {
  await job.updateProgress(0);
  
  // 1. Clone repository (5-30s)
  const repo = await cloneRepo(job.data.repoUrl);
  await job.updateProgress(25);
  
  // 2. Parallel scanners (2-10 min)
  const [sast, sca, secrets, container] = await Promise.all([
    runSAST(repo),
    runSCA(repo),
    runSecrets(repo),
    runContainerScan(repo)
  ]);
  await job.updateProgress(75);
  
  // 3. Aggregate results (5-15s)
  const results = aggregateResults([sast, sca, secrets, container]);
  await job.updateProgress(100);
  
  return results;
}, {
  concurrency: 5,
  limiter: { max: 100, duration: 1000 }
});
```

**Retry Strategy:**
- Max attempts: 3-5
- Exponential backoff: 1s, 2s, 4s, 8s, 16s
- Dead Letter Queue (DLQ) for failed jobs
- Timeout: 10 min (quick), 20 min (standard), 60 min (deep)

### 2.5 Ölçeklenebilir Mimari Tasarımı

**Phase 1: Modular Monolith (0-10K scans/day)**
```
API Gateway (Express/Fiber)
  ↓
Queue (BullMQ/Redis)
  ↓
Worker Pool (5-10 workers)
  ├── Clone Service
  ├── SAST Scanner
  ├── SCA Scanner
  ├── Secrets Scanner
  └── Aggregation Service
  ↓
PostgreSQL + Redis Cache
```

**Phase 2: Microservices (10K-50K scans/day)**
```
API Gateway
  ├── Repository Service (clone, metadata)
  ├── SAST Service (code analysis)
  ├── SCA Service (dependency scan)
  ├── Secrets Service (secret detection)
  ├── Aggregation Service (result merge)
  └── Reporting Service (PDF/HTML/JSON)
```

**Kubernetes Deployment:**
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: security-scanner-worker
spec:
  replicas: 3
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
      - name: scanner
        image: scanner:latest
        resources:
          requests:
            memory: "2Gi"
            cpu: "1"
          limits:
            memory: "4Gi"
            cpu: "2"
        volumeMounts:
        - name: workspace
          mountPath: /workspace
      volumes:
      - name: workspace
        emptyDir:
          sizeLimit: 10Gi
```

**Horizontal Pod Autoscaler:**
```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
spec:
  scaleTargetRef:
    kind: Deployment
    name: security-scanner-worker
  minReplicas: 2
  maxReplicas: 50
  metrics:
  - type: External
    external:
      metric:
        name: queue_depth
      target:
        averageValue: "10"
```

---

## 3. GÜVENLİK TARAMA ARAÇLARI (2024-2025)

### 3.1 SAST (Static Application Security Testing)

**Önerilen Araçlar:**

**Primary: Semgrep (Open Source + Pro)**
- **Performans:** \u003c20 saniye (typical repo)
- **Dil Desteği:** 30+ dil
- **장점:** Hızlı, özelleştirilebilir kurallar, CI/CD friendly
- **Integration:** CLI, API, Docker
- **Maliyet:** Free (Community), $25/dev/month (Team)

**Secondary: CodeQL (GitHub)**
- **Accuracy:** ~88% accuracy, 5% FP rate
- **Dil Desteği:** Java, TypeScript, Python, C++, Go, Ruby, C#, Swift
- **장점:** Deep semantic analysis, low FP, query as code
- **단점:** Slower (5-30 min), steeper learning curve
- **Maliyet:** Free (public repos), $19-99/user/month (Enterprise)

**Comparison:**
| Tool | Speed | Accuracy | Languages | FP Rate | Cost |
|------|-------|----------|-----------|---------|------|
| Semgrep | ⚡⚡⚡ | 82% | 30+ | 12% | $ |
| CodeQL | ⚡⚡ | 88% | 8 | 5% | $$ |
| Snyk Code | ⚡⚡⚡ | 85% | 10+ | 8% | $$$ |
| SonarQube | ⚡⚡ | 80% | 25+ | 15% | $-$$$ |

### 3.2 Dependency Security (SCA)

**Multi-Language Strategy:**

**JavaScript/Node.js:**
- `npm audit` - Built-in, free, fast
- `Snyk Open Source` - Best accuracy, auto-fix PRs
- `retire.js` - JavaScript library vulnerabilities

**Python:**
- `pip-audit` - Official tool, CVE database
- `Safety` - PyPI vulnerability DB
- `Snyk` - Comprehensive

**Java:**
- `OWASP Dependency-Check` - Free, comprehensive
- `Snyk` - Maven/Gradle support
- Maven: `mvn dependency:tree`

**Go:**
- `govulncheck` - Official, reachability analysis
- Command: `govulncheck ./...`
- SARIF output support

**C#/.NET:**
- `dotnet list package --vulnerable` - Built-in
- NuGet audit (built-in since .NET 8)

**PHP:**
- `composer audit` - Built-in (v2.4+)
- Symfony security checker

**Ruby:**
- `bundle-audit` - Gemfile.lock scanner
- ruby-advisory-database

**Rust:**
- `cargo-audit` - RustSec Advisory Database

**Implementation:**
```bash
# Multi-language dependency scan script
case $LANGUAGE in
  "javascript")
    npm audit --json > audit-npm.json
    ;;
  "python")
    pip-audit --format json > audit-pip.json
    ;;
  "go")
    govulncheck -json ./... > audit-go.json
    ;;
  "java")
    mvn org.owasp:dependency-check-maven:check
    ;;
esac
```

### 3.3 Secrets Detection

**Önerilen: TruffleHog v3 + Gitleaks**

**TruffleHog v3:**
- **Detectors:** 800+ secret types
- **Verification:** Active API validation (reduces FP)
- **Accuracy:** 52% recall, 85% precision, verification ile FP çok düşük
- **Speed:** Fast, parallel processing
- **Command:**
```bash
trufflehog git file://. --json > secrets.json
```

**Gitleaks:**
- **Speed:** ⚡⚡⚡ Very fast (Go-based)
- **Accuracy:** 88% precision
- **Simplicity:** Easy config, SARIF output
- **Command:**
```bash
gitleaks detect --source . --report-format sarif --report-path gitleaks.sarif
```

**GitGuardian (Premium Alternative):**
- 450+ secret types (industry leader)
- 98%+ true positive rate
- Validity checking
- Honeytokens for breach detection
- Pricing: Free \u003c25 devs, commercial tiers

**Secrets Kategorileri:**
- API Keys (AWS, GCP, Azure, Stripe, etc.)
- Private Keys (SSH, PGP, SSL)
- Database Credentials
- OAuth Tokens
- JWT Secrets
- Password strings

### 3.4 Container/Dockerfile Security

**Önerilen: Trivy (All-in-One)**

**Trivy v0.66.0+:**
- **Kapsamlı:** CVEs + misconfigurations + secrets + SBOM
- **Hız:** Very fast (Go-based)
- **Accuracy:** High detection, low FP
- **CVE Databases:** NVD + distro-specific + language-specific
- **Free:** Open source (Apache 2.0)
- **GitHub Stars:** 29,100+ (highest adoption)

**Command:**
```bash
trivy image nginx:latest --format sarif --output trivy-image.sarif
trivy fs Dockerfile --scanners config,secret --format json
```

**Alternative: Grype**
- SBOM-first approach (uses Syft)
- Fast, accurate
- Smaller database updates
- Good for bandwidth-constrained environments

### 3.5 IaC (Infrastructure as Code) Security

**Önerilen: Checkov (Most Comprehensive)**

**Checkov v3.x:**
- **Policies:** 1,000+ built-in
- **Frameworks:** Terraform, CloudFormation, K8s, Helm, Dockerfile, Serverless, ARM, Bicep, Ansible
- **Graph Analysis:** Relationship-based checks
- **Custom Policies:** Python + YAML
- **Compliance:** CIS, NIST, PCI-DSS

**Command:**
```bash
checkov -d . --framework terraform --output json
```

**Alternative: KICS**
- 1,500+ queries
- OPA Rego-based (powerful)
- GitLab default IaC scanner
- Multi-cloud support

**Note:** tfsec is deprecated, migrated to Trivy

**IaC Scan Targets:**
- Terraform (.tf files)
- CloudFormation (YAML/JSON)
- Kubernetes manifests
- Helm charts
- Dockerfiles
- Azure ARM templates
- Ansible playbooks

---

## 4. ÇOKLU DİL DESTEĞİ

### 4.1 Language Detection

**Önerilen: GitHub Linguist**

```ruby
# Via Ruby gem
linguist --json > languages.json

# Alternative: Enry (Go port)
enry --json > languages.json
```

**Detection Methods:**
1. File extensions (.js, .py, .java)
2. Filenames (Makefile, Dockerfile)
3. Shebang lines (#!/usr/bin/env python)
4. Heuristics (ambiguous files)
5. Content analysis

**Configuration (.gitattributes):**
```
*.md linguist-documentation
vendor/ linguist-vendored
dist/ linguist-generated
```

### 4.2 Language-Specific Security Tools Matrix

| Language | SAST | Dependency | Package Manager | Integration |
|----------|------|------------|-----------------|-------------|
| **JavaScript/TypeScript** | ESLint + Semgrep | npm audit, Snyk | npm, yarn, pnpm | ✅ Easy |
| **Python** | Bandit | pip-audit, Safety | pip, poetry | ✅ Easy |
| **Java** | SpotBugs + FindSecBugs | OWASP Dep-Check | Maven, Gradle | ⚠️ Medium |
| **Go** | gosec | govulncheck | go modules | ✅ Easy |
| **C#/.NET** | Security Code Scan | dotnet list package | NuGet | ✅ Easy |
| **PHP** | PHPStan, Psalm | composer audit | Composer | ✅ Easy |
| **Ruby** | Brakeman | bundle-audit | Bundler | ✅ Easy |
| **Rust** | clippy | cargo-audit | Cargo | ✅ Easy |

### 4.3 Unified Result Format: SARIF

**SARIF 2.1.0 (OASIS Standard):**
```json
{
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "Semgrep",
        "version": "1.115.0",
        "rules": [...]
      }
    },
    "results": [{
      "ruleId": "javascript.lang.security.audit.sql-injection",
      "level": "error",
      "message": {"text": "Potential SQL injection"},
      "locations": [{
        "physicalLocation": {
          "artifactLocation": {"uri": "src/db.js"},
          "region": {"startLine": 45}
        }
      }],
      "partialFingerprints": {"primaryLocationLineHash": "abc123"}
    }]
  }]
}
```

**Benefits:**
- Tool-agnostic standardization
- GitHub Code Scanning integration
- Azure DevOps support
- Deduplication via fingerprints
- Rich metadata (severity, CWE, fix suggestions)

### 4.4 Paralel Tarama Stratejisi

**Language-Specific Pipeline:**
```
Repository → Language Detection
  ↓
JavaScript → [ESLint, npm audit, Semgrep] → SARIF
Python → [Bandit, pip-audit, Semgrep] → SARIF
Java → [SpotBugs, OWASP Dep-Check] → SARIF
Go → [gosec, govulncheck] → SARIF
  ↓
Result Aggregation → Unified Dashboard
```

**Worker Pool Sizing:**
- CPU-bound (code analysis): workers = CPU cores
- I/O-bound (dependency downloads): workers = CPU cores × 4-10

**Performance:**
- Small repo (\u003c10K LOC): \u003c1 minute
- Medium repo (10K-100K LOC): 2-7 minutes
- Large repo (\u003e100K LOC): 7-35 minutes

---

## 5. GÜVENLİK AÇIĞI KATEGORİLERİ

### 5.1 OWASP Top 10 2021

1. **A01:2021 - Broken Access Control**
   - Unauthorized data access
   - Missing function level access control
   - CWE-22, CWE-23, CWE-35, CWE-59

2. **A02:2021 - Cryptographic Failures**
   - Sensitive data exposure
   - Weak encryption algorithms
   - CWE-259, CWE-327, CWE-331

3. **A03:2021 - Injection**
   - SQL Injection (CWE-89)
   - Command Injection (CWE-78)
   - XSS (CWE-79)
   - LDAP, NoSQL, OS command injection

4. **A04:2021 - Insecure Design**
   - Missing security controls in design
   - Threat modeling failures
   - CWE-209, CWE-256, CWE-501

5. **A05:2021 - Security Misconfiguration**
   - Default credentials
   - Unnecessary features enabled
   - Missing security headers
   - CWE-16

6. **A06:2021 - Vulnerable and Outdated Components**
   - Known CVEs in dependencies
   - Unsupported software versions
   - CWE-1104

7. **A07:2021 - Identification and Authentication Failures**
   - Weak passwords
   - Session management issues
   - CWE-287, CWE-384

8. **A08:2021 - Software and Data Integrity Failures**
   - Insecure deserialization (CWE-502)
   - CI/CD pipeline vulnerabilities
   - Auto-update without verification

9. **A09:2021 - Security Logging and Monitoring Failures**
   - Insufficient logging
   - No alerting
   - CWE-778, CWE-117

10. **A10:2021 - Server-Side Request Forgery (SSRF)**
    - Fetching remote resources without validation
    - CWE-918

### 5.2 CWE Top 25 (2024)

**Most Dangerous:**
- **CWE-89:** SQL Injection
- **CWE-79:** Cross-site Scripting (XSS)
- **CWE-787:** Out-of-bounds Write
- **CWE-20:** Improper Input Validation
- **CWE-125:** Out-of-bounds Read
- **CWE-78:** OS Command Injection
- **CWE-416:** Use After Free
- **CWE-22:** Path Traversal
- **CWE-352:** CSRF
- **CWE-434:** Unrestricted Upload

### 5.3 Severity Levels (CVSS v3.1)

**Scoring:**
```
Critical: 9.0 - 10.0 (immediate action)
High:     7.0 - 8.9  (urgent remediation)
Medium:   4.0 - 6.9  (planned remediation)
Low:      0.1 - 3.9  (informational)
```

**CVSS Calculator Factors:**
- Attack Vector (Network/Adjacent/Local/Physical)
- Attack Complexity (Low/High)
- Privileges Required (None/Low/High)
- User Interaction (None/Required)
- Scope (Unchanged/Changed)
- Impact: Confidentiality/Integrity/Availability

### 5.4 Prioritization Strategy

**Risk Score Formula:**
```
Risk Score = CVSS × Exploitability × Reachability × Business Impact

Where:
- CVSS: 0.0 - 10.0
- Exploitability (EPSS): 0.0 - 1.0
- Reachability: 0.0 (not used) or 1.0 (code path exists)
- Business Impact: 0.5 - 2.0 (low to critical asset)
```

**Triage Order:**
1. **Critical + Exploitable + Reachable** (immediate fix)
2. **High + Exploitable** (urgent)
3. **High + Reachable** (high priority)
4. **Medium + Exploitable** (medium priority)
5. **Others** (backlog)

---

## 6. API TASARIMI

### 6.1 RESTful Endpoint Yapısı

**Core Endpoints:**
```
POST   /api/v1/scans                    # Create scan
GET    /api/v1/scans                    # List scans (paginated)
GET    /api/v1/scans/{id}               # Get scan details
GET    /api/v1/scans/{id}/status        # Get scan status
GET    /api/v1/scans/{id}/results       # Get scan results
DELETE /api/v1/scans/{id}               # Cancel scan

POST   /api/v1/repositories             # Register repository
GET    /api/v1/repositories/{id}/scans  # Repository scan history
GET    /api/v1/vulnerabilities          # List vulnerabilities
```

### 6.2 Request/Response Formats

**Scan Request:**
```json
POST /api/v1/scans
{
  "repository": {
    "url": "https://github.com/org/repo",
    "branch": "main",
    "commit": "abc123"
  },
  "scan_options": {
    "scan_types": ["sast", "sca", "secrets", "container"],
    "severity_threshold": "medium",
    "exclude_paths": ["tests/", "docs/"]
  },
  "notifications": {
    "webhooks": [{
      "url": "https://api.example.com/webhooks/scan",
      "events": ["scan.completed", "scan.failed"],
      "secret": "whsec_..."
    }]
  }
}
```

**Scan Response (202 Accepted):**
```json
{
  "scan_id": "scan_789xyz",
  "status": "queued",
  "created_at": "2025-09-30T10:30:00Z",
  "estimated_duration": 300,
  "links": {
    "self": "/api/v1/scans/scan_789xyz",
    "status": "/api/v1/scans/scan_789xyz/status",
    "results": "/api/v1/scans/scan_789xyz/results"
  }
}
```

**Results Response:**
```json
{
  "scan_id": "scan_789xyz",
  "status": "completed",
  "summary": {
    "total_vulnerabilities": 47,
    "by_severity": {
      "critical": 2,
      "high": 8,
      "medium": 15,
      "low": 22
    },
    "by_category": {
      "sast": 15,
      "sca": 25,
      "secrets": 5,
      "container": 2
    }
  },
  "vulnerabilities": [{
    "id": "vuln_001",
    "title": "SQL Injection in login handler",
    "severity": "critical",
    "category": "sast",
    "cwe_id": "CWE-89",
    "owasp": "A03:2021-Injection",
    "cvss_score": 9.8,
    "location": {
      "file": "src/auth/login.js",
      "line": 45,
      "code_snippet": "..."
    },
    "remediation": {
      "description": "Use parameterized queries",
      "code_example": "...",
      "references": ["https://..."]
    }
  }]
}
```

### 6.3 Authentication & Authorization

**OAuth 2.0 + JWT:**
```
1. User authorizes application
2. Exchange code for access token
3. JWT token in Authorization header
4. Token validation on each request
```

**API Key (Alternative):**
```
Authorization: Bearer sk_live_abc123def456...
```

**Rate Limits:**
```
Free:       10 scans/hour,  1 concurrent
Pro:        100 scans/hour, 5 concurrent
Enterprise: 1000 scans/hour, 20 concurrent
```

**Headers:**
```http
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 75
X-RateLimit-Reset: 1727779800
```

### 6.4 Rate Limiting Implementation

**Token Bucket Algorithm:**
```python
class TokenBucket:
    def __init__(self, capacity, refill_rate):
        self.capacity = capacity
        self.tokens = capacity
        self.refill_rate = refill_rate  # tokens/second
    
    def consume(self, tokens=1):
        self._refill()
        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        return False  # Rate limited
```

**429 Response:**
```json
{
  "error": {
    "code": "RATE_LIMIT_EXCEEDED",
    "message": "Rate limit exceeded. Try again in 45 seconds.",
    "retry_after": 45,
    "limit": 100
  }
}
```

### 6.5 Webhook Support

**Event Types:**
- `scan.queued`
- `scan.started`
- `scan.completed`
- `scan.failed`
- `vulnerability.detected` (real-time)

**Webhook Payload:**
```json
{
  "event": "scan.completed",
  "timestamp": "2025-09-30T10:35:30Z",
  "data": {
    "scan_id": "scan_789xyz",
    "repository": "org/repo",
    "summary": {
      "total_vulnerabilities": 47,
      "critical": 2
    }
  }
}
```

**HMAC Signature Security:**
```http
POST /webhooks/scan
X-Webhook-Signature: sha256=abc123...
Content-Type: application/json

{...}
```

**Verification:**
```javascript
const crypto = require('crypto');

function verifySignature(payload, signature, secret) {
  const expected = crypto
    .createHmac('sha256', secret)
    .update(JSON.stringify(payload))
    .digest('hex');
  
  return crypto.timingSafeEqual(
    Buffer.from(expected),
    Buffer.from(signature.replace('sha256=', ''))
  );
}
```

**Retry Logic:**
- Max 3 attempts
- Exponential backoff: 5s, 10s, 20s
- Timeout: 10 seconds
- Don't retry 4xx errors

---

## 7. PERFORMANS VE ÖLÇEKLENEBİLİRLİK

### 7.1 Fast Scan vs Deep Analysis

**Scan Modes:**

| Mode | Duration | Scope | Use Case |
|------|----------|-------|----------|
| **Quick** | 5-10 min | Changed files, surface issues | PR blocking |
| **Standard** | 15-30 min | Full repo, common patterns | CI/CD pipeline |
| **Deep** | 30-60 min | Inter-procedural, dataflow | Nightly/release |

**Incremental Scanning:**
```bash
# GitHub CodeQL approach
# 20-40% faster for small commits
git diff --name-only main...feature-branch > changed_files.txt
codeql analyze --files changed_files.txt
```

**Performance Metrics:**
- Small repos (\u003c10K LOC): \u003c1 min
- Medium repos (10K-100K LOC): 2-7 min
- Large repos (\u003e100K LOC): 7-35 min

### 7.2 Caching Strategies

**Redis Caching:**

```javascript
// Repository metadata cache (5-10 min TTL)
const repoKey = `repo:${owner}:${name}`;
let metadata = await redis.get(repoKey);
if (!metadata) {
  metadata = await fetchGitHubRepo(owner, name);
  await redis.setex(repoKey, 600, JSON.stringify(metadata));
}

// Scan result cache (24-48 hour TTL)
const scanKey = `scan:${repoUrl}:${commitSha}`;
let results = await redis.get(scanKey);
if (!results) {
  results = await performScan(repo);
  await redis.setex(scanKey, 86400, JSON.stringify(results));
}

// Dependency vulnerability cache (4-6 hour TTL)
const depKey = `vuln:${packageName}:${version}`;
let vulns = await redis.get(depKey);
```

**Cache Hit Rates:**
- Cold cache: 0-20%
- Warm cache: 70-85%
- Hot cache (incremental): 90-95%

**Cache Invalidation:**
- On git push: Clear repo-specific caches
- On CVE update: Clear dependency caches
- On rule update: Clear SAST result caches

### 7.3 Parallel Processing

**Worker Pool Sizing:**
```
CPU-bound (SAST): workers = CPU cores
I/O-bound (API calls): workers = CPU cores × 4-10

Example:
- 8-core machine
- SAST workers: 8
- Dependency download workers: 32
```

**Go Implementation:**
```go
type Worker struct {
    jobs    <-chan Job
    results chan<- Result
}

func main() {
    jobs := make(chan Job, 100)
    results := make(chan Result, 100)
    
    // Start worker pool
    for i := 0; i < runtime.NumCPU(); i++ {
        go worker(jobs, results)
    }
    
    // Queue jobs
    for _, repo := range repositories {
        jobs <- Job{RepoURL: repo}
    }
}
```

**Parallel Scanners:**
```javascript
// Run all scanners in parallel
const scanResults = await Promise.all([
  runSAST(repo),      // 2-5 min
  runSCA(repo),       // 1-3 min
  runSecrets(repo),   // 30-60 sec
  runContainer(repo)  // 1-2 min
]);

// Total time: max(individual times) ≈ 5 min
// vs sequential: sum(individual times) ≈ 10 min
```

### 7.4 Resource Limitations

**Repository Size Limits:**
- **Quick scan:** 500 MB max
- **Standard scan:** 1 GB max
- **Deep scan:** 5 GB max
- **Rejection:** \u003e5 GB (configurable)

**Scan Timeouts:**
- **Quick:** 5-10 minutes
- **Standard:** 15-20 minutes
- **Deep:** 30-60 minutes
- **Hard timeout:** 2 hours

**Memory Limits:**
- Small repos (\u003c100 MB): 1-2 GB RAM
- Medium repos (100 MB-1 GB): 2-4 GB RAM
- Large repos (1-5 GB): 4-8 GB RAM

**Disk Space:**
- Working directory: 3× repository size
- Cache: 20-50 GB
- Total per worker: 100-500 GB

### 7.5 Optimization Techniques

**Shallow Clone:**
```bash
# 90% faster than full clone
git clone --depth 1 --single-branch <url>
```

**Sparse Checkout (Monorepos):**
```bash
git sparse-checkout init --cone
git sparse-checkout set src/ tests/
# 60-90% reduction in working directory size
```

**Binary File Filtering:**
```
Skip extensions:
.jpg, .png, .gif, .pdf, .zip, .exe, .dll, .so
```

**File Type Inclusion:**
```
Scan only:
.js, .ts, .py, .java, .go, .rb, .php, .c, .cpp
.yml, .yaml, .json, .xml, .toml
Dockerfile, .tf, .hcl
```

**Incremental Analysis:**
```bash
# Only changed files
git diff --name-only HEAD~1 HEAD | xargs semgrep
```

---

## 8. GÜVENLİK VE GİZLİLİK

### 8.1 Kullanıcı Verisi Güvenliği

**Authentication:**
- OAuth 2.0 with JWT tokens (RS256)
- API keys with bcrypt hashing
- 2FA support
- Session management (Redis)

**Authorization:**
- Role-Based Access Control (RBAC)
- Scan ownership verification
- Organization-level permissions

**Data Encryption:**
- TLS 1.3 for data in transit
- AES-256 for data at rest
- Database encryption (PostgreSQL)

### 8.2 Repository Data Management

**Temporary Storage:**
- Clone to ephemeral disk (tmpfs)
- Immediate deletion after scan
- No persistent repository storage
- Scan results only (not source code)

**Data Retention:**
- Scan metadata: 90 days
- Vulnerability findings: 1 year
- Aggregated statistics: Indefinite
- User deletion: Complete purge

### 8.3 Secrets Güvenliği

**Prevention:**
- No secrets in logs
- No secrets in error messages
- Redact sensitive data in outputs
- Secure secret storage (Vault/KMS)

**Detection:**
- TruffleHog/Gitleaks in our own code
- Pre-commit hooks
- CI/CD scanning
- Regular audits

**Incident Response:**
- Automated secret rotation
- Alert security team
- Invalidate exposed secrets
- Notify affected users

### 8.4 Compliance

**GDPR:**
- Data minimization
- Right to deletion
- Data portability
- Consent management
- Privacy policy

**SOC 2 Type II:**
- Security controls documentation
- Access controls and monitoring
- Incident response procedures
- Regular audits
- Vendor management

**ISO 27001:**
- Information security management
- Risk assessment
- Security policies
- Continuous improvement

---

## 9. RAPORLAMA VE SONUÇ FORMATI

### 9.1 Report Formats

**JSON (Machine-Readable):**
```json
{
  "scan_id": "...",
  "repository": {...},
  "summary": {...},
  "vulnerabilities": [...]
}
```

**SARIF (Standard):**
```json
{
  "version": "2.1.0",
  "runs": [{...}]
}
```

**HTML (Human-Readable):**
- Interactive dashboard
- Filterable tables
- Code snippets with syntax highlighting
- Remediation guidance
- Export to PDF

**PDF (Executive Summary):**
- High-level metrics
- Charts and graphs
- Compliance mapping
- Recommendations
- Trend analysis

**CSV/Excel (Data Analysis):**
- Bulk export for analysis
- Custom reporting
- Integration with BI tools

### 9.2 Severity Levels

**Classification:**
```
Critical: 9.0-10.0 (CVSS)
  - Immediate exploitation
  - Data breach potential
  - RCE vulnerabilities
  - Action: Fix immediately

High: 7.0-8.9
  - Likely exploitation
  - Significant impact
  - Privilege escalation
  - Action: Fix within 7 days

Medium: 4.0-6.9
  - Possible exploitation
  - Moderate impact
  - XSS, CSRF
  - Action: Fix within 30 days

Low: 0.1-3.9
  - Unlikely exploitation
  - Minimal impact
  - Information disclosure
  - Action: Backlog
```

### 9.3 Remediation Suggestions

**AI-Powered Fixes (Future):**
```json
{
  "vulnerability": "SQL Injection",
  "ai_fix": {
    "confidence": 0.85,
    "before": "query = 'SELECT * FROM users WHERE id = ' + userId",
    "after": "query = 'SELECT * FROM users WHERE id = ?'\ndb.execute(query, [userId])",
    "explanation": "Use parameterized queries to prevent SQL injection"
  }
}
```

**Manual Guidance:**
- Detailed explanation
- Code examples
- Best practices
- External references (OWASP, CWE)
- Documentation links

**Auto-Fix PR Generation:**
```
For dependency vulnerabilities:
1. Detect vulnerable version
2. Find fixed version
3. Generate PR with update
4. Include changelog and breaking changes
```

### 9.4 CVE References

**Vulnerability Database:**
```json
{
  "cve_id": "CVE-2024-12345",
  "cwe_id": "CWE-89",
  "owasp": "A03:2021-Injection",
  "cvss_score": 9.8,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "epss_score": 0.95,
  "references": [
    "https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
    "https://github.com/advisories/GHSA-..."
  ],
  "patch_available": true,
  "exploits_available": true
}
```

---

## 10. BEST PRACTICES VE REFERANSLAR

### 10.1 Competitive Analysis Summary

**Snyk:**
- **Strength:** Developer UX, speed, AI-powered fixes (80% accuracy)
- **Weakness:** Cost at scale
- **Lesson:** Prioritize developer experience

**GitHub Advanced Security:**
- **Strength:** Native integration, CodeQL accuracy (88%)
- **Weakness:** GitHub-only, limited languages
- **Lesson:** Platform integration is critical

**Semgrep:**
- **Strength:** Fast (\u003c20s), customizable rules, open source
- **Weakness:** Limited cross-file analysis (free tier)
- **Lesson:** Speed + customization matters

**Checkmarx:**
- **Strength:** Enterprise depth, 35+ languages
- **Weakness:** Expensive, complex setup
- **Lesson:** Enterprise needs comprehensive coverage

**SonarQube:**
- **Strength:** Code quality + security, quality gates
- **Weakness:** Not pure security tool
- **Lesson:** Unified quality+security appeals to some

**GitGuardian:**
- **Strength:** Best secrets detection (450+ types, 98% TP)
- **Weakness:** Specialized tool
- **Lesson:** Specialist tools have place

### 10.2 Integration Patterns

**CI/CD Integration:**
```yaml
# GitHub Actions example
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Security Scan
        run: |
          curl -X POST $SCANNER_API_URL/scans \
            -H "Authorization: Bearer ${{ secrets.SCANNER_API_KEY }}" \
            -d '{"repository":{"url":"${{ github.repository }}"}}'
      
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: results.sarif
```

**Pre-commit Hooks:**
```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: security-scan
        name: Security Scan
        entry: security-scanner scan --quick
        language: system
        pass_filenames: false
```

### 10.3 Open Source Alternatives

**Complete Security Platforms:**
- **OWASP DefectDojo** - Vulnerability management
- **Trivy** - All-in-one scanner (containers + IaC + secrets)
- **Semgrep** - SAST (open source core)

**Specialized Tools:**
- **SAST:** Bandit (Python), Brakeman (Ruby), gosec (Go)
- **SCA:** OWASP Dependency-Check, OSV-Scanner
- **Secrets:** TruffleHog, Gitleaks, detect-secrets
- **Containers:** Trivy, Grype, Clair
- **IaC:** Checkov, KICS, Terrascan

### 10.4 Emerging Trends (2024-2025)

1. **AI Integration:**
   - Auto-fix generation (Snyk 80% accuracy baseline)
   - Intelligent triage (Semgrep Assistant)
   - Risk prioritization

2. **Reachability Analysis:**
   - Focus on exploitable vulnerabilities
   - Snyk: 90% coverage of High/Critical CVEs
   - Significant noise reduction (7% exploitable)

3. **Supply Chain Security:**
   - SBOM generation (CycloneDX, SPDX)
   - Dependency provenance
   - Software attestation

4. **Platform Consolidation:**
   - Unified SAST+SCA+Secrets+IaC+Container
   - Single dashboard and API
   - Reduced tool sprawl

5. **Developer Experience:**
   - IDE-first development
   - Pre-commit hooks
   - Real-time feedback (\u003c1s in IDE)

---

## 11. IMPLEMENTATION ROADMAP

### Phase 1: MVP (Months 1-3)

**Core Features:**
- ✅ GitHub API integration (shallow clone)
- ✅ Basic SAST (Semgrep)
- ✅ Dependency scanning (language-specific tools)
- ✅ Secrets detection (Gitleaks)
- ✅ Simple REST API (scan endpoints)
- ✅ JSON reports
- ✅ Queue system (BullMQ + Redis)
- ✅ Basic dashboard

**Tech Stack:**
- Backend: Node.js/Go
- Queue: Redis + BullMQ
- Database: PostgreSQL
- Deployment: Docker containers

**Metrics:**
- Support 3-5 languages
- \u003c10 concurrent scans
- 5-15 min scan time
- Basic severity classification

### Phase 2: Growth (Months 4-6)

**Enhanced Features:**
- ✅ All 8 major languages
- ✅ Container scanning (Trivy)
- ✅ IaC scanning (Checkov)
- ✅ SARIF output
- ✅ HTML reports
- ✅ Webhook notifications
- ✅ CI/CD integration (GitHub Actions)
- ✅ Rate limiting
- ✅ Authentication (OAuth 2.0)

**Improvements:**
- Incremental scanning
- Parallel processing
- Redis caching
- Result deduplication
- Dashboard enhancements

**Metrics:**
- 50-100 concurrent scans
- 3-10 min scan time
- 8 languages supported
- \u003c10% false positive rate

### Phase 3: Scale (Months 7-12)

**Advanced Features:**
- ✅ AI-powered remediation suggestions
- ✅ Reachability analysis
- ✅ Custom rule engine
- ✅ Multi-repo tracking
- ✅ Compliance reporting
- ✅ SBOM generation
- ✅ Advanced dashboard (trends, analytics)
- ✅ Enterprise features (SSO, RBAC)

**Infrastructure:**
- Kubernetes deployment
- Auto-scaling (HPA)
- Microservices architecture
- RabbitMQ migration
- Time-series database

**Metrics:**
- 500+ concurrent scans
- 2-5 min scan time
- 95%+ scan success rate
- 70%+ cache hit rate

### Phase 4: Enterprise (Year 2+)

**Enterprise Features:**
- Multi-organization support
- Custom policies
- Compliance templates (SOC 2, PCI-DSS)
- Advanced RBAC
- Audit logs
- SLA guarantees
- Professional services
- Dedicated support

**Differentiators:**
- Superior AI remediation (\u003e80% accuracy)
- Better reachability analysis
- Integrated developer training
- Cost-effective pricing
- Open source community

---

## 12. SUCCESS METRICS

### 12.1 Performance KPIs

- **Scan Duration:** P95 \u003c 10 min
- **Queue Depth:** Average \u003c 10 jobs
- **Success Rate:** \u003e 95%
- **Timeout Rate:** \u003c 5%
- **Cache Hit Rate:** \u003e 70%

### 12.2 Accuracy KPIs

- **False Positive Rate:** \u003c 10%
- **True Positive Rate:** \u003e 85%
- **CVE Coverage:** \u003e 90% of NVD
- **Secret Detection:** \u003e 95% accuracy

### 12.3 Business KPIs

- **User Growth:** 20% MoM
- **Scan Volume:** 10K+ scans/month
- **User Retention:** \u003e 80%
- **NPS:** \u003e 50
- **Support Tickets:** \u003c 5% of users

---

## 13. CONCLUSION

Bu PRD, modern bir GitHub repository güvenlik analizi aracı için kapsamlı bir teknik blueprint sunmaktadır. 2024-2025'in en güncel teknolojileri, araçları ve best practice'lerini içermektedir.

**核心 Öneriler:**

1. **Teknoloji Stack:** Go (backend), BullMQ (queue), PostgreSQL (database), Redis (cache)
2. **Security Tools:** Semgrep (SAST), language-specific SCA, TruffleHog/Gitleaks (secrets), Trivy (containers), Checkov (IaC)
3. **Architecture:** Modular monolith → Microservices migration at scale
4. **Performance:** Shallow clones, parallel processing, Redis caching, incremental scanning
5. **API:** RESTful with SARIF output, OAuth 2.0, webhook support
6. **Differentiation:** Speed + accuracy balance, developer UX focus, cost-effective pricing

**Rekabet Avantajları:**
- Snyk'dan daha hızlı (Semgrep \u003c20s)
- CodeQL'den daha erişilebilir (open source foundation)
- Checkmarx'ten daha uygun fiyatlı
- GitGuardian kadar güçlü secrets detection
- SonarQube kadar kapsamlı

**Başarı Faktörleri:**
- Developer experience (non-negotiable)
- AI-powered intelligence (fixes, triage, prioritization)
- Platform integration (seamless workflows)
- Speed at scale (minutes not hours)
- Clear differentiation (unique value proposition)

Bu PRD belgesi, implementasyon için gerekli tüm teknik detayları, araç önerilerini, mimari kararları ve best practice'leri içermektedir. Takımınız bu belgeyi referans alarak dünya standardında bir güvenlik analizi platformu geliştirebilir.