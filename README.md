# MCP Security Gateway

A self-hosted, zero-trust security gateway for LLM applications using Model Context Protocol (MCP).

## 🛡️ Features

- **Tiered Detection Pipeline**
  - **Tier 1 (30-50ms)**: DeBERTa prompt injection, Presidio PII, regex patterns, SQL injection
  - **Tier 2 (200-800ms)**: Groq LLM semantic analysis with SKILL.md modules
  - **Tier 3 (5-20ms)**: LangGraph policy orchestration

- **OWASP LLM Top 10 Coverage**
  - Prompt injection detection (>95% accuracy)
  - Jailbreak prevention
  - PII redaction
  - SQL injection blocking
  - Social engineering detection

- **MCP Tools**
  - `validate_prompt` - Validate user prompts for threats
  - `check_tool_safety` - Check tool call safety
  - `verify_conversation` - Multi-turn attack detection
  - `gate_tool_access` - Role-based tool access control

## 🚀 Quick Start

### Prerequisites

- Python 3.11+
- Groq API key (free tier: https://console.groq.com)

### Installation

```bash
# Clone or copy the project
cd mcp-security-gateway

# Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows
source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt

# Download spaCy model
python -m spacy download en_core_web_sm

# Copy environment file
copy .env.example .env  # Windows
cp .env.example .env  # Linux/Mac

# Edit .env and add your GROQ_API_KEY
```

### Running the Server

```bash
# Run directly
python mcp_security_server.py

# Or with Docker
docker-compose up -d
```

## 📁 Project Structure

```
mcp-security-gateway/
├── mcp_security_server.py      # Main MCP server
├── config.py                   # Configuration
├── models.py                   # Data models
├── detectors/                  # Tier 1 & 2 detectors
│   ├── deberta_detector.py     # DeBERTa prompt injection
│   ├── pii_detector.py         # Presidio PII detection
│   ├── pattern_matcher.py      # Regex patterns
│   ├── sql_injection_detector.py
│   └── groq_analyzer.py        # Tier 2 LLM analysis
├── policy/                     # Tier 3 orchestration
│   ├── langgraph_engine.py     # Policy engine
│   └── session_manager.py      # Multi-turn tracking
├── storage/                    # Logging & caching
│   ├── audit_logger.py
│   └── cache_manager.py
├── skills/                     # SKILL.md modules
│   ├── user/
│   │   ├── prompt-injection-analyzer/
│   │   ├── jailbreak-detector/
│   │   ├── social-engineering-detector/
│   │   └── tool-intent-validator/
│   └── policies/
│       ├── default-policy.yaml
│       └── tool-permissions.yaml
└── tests/
    ├── attack_vectors.json     # 80+ test attacks
    └── test_integration.py
```

## 🔧 Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `GROQ_API_KEY` | Groq API key (required) | - |
| `DATABASE_URL` | SQLite database path | `sqlite+aiosqlite:///./security_gateway.db` |
| `REDIS_URL` | Redis URL (optional) | - |
| `TIER1_BLOCK_THRESHOLD` | Block if confidence >= | `0.9` |
| `TIER1_ALLOW_THRESHOLD` | Allow if confidence <= | `0.3` |

### Decision Logic

```
Confidence > 0.9  → BLOCK immediately
Confidence < 0.3  → ALLOW immediately
0.3 ≤ Conf ≤ 0.9 → Escalate to Tier 2
```

## 📊 Performance Targets

| Metric | Target |
|--------|--------|
| Tier 1 latency (85% of requests) | <100ms |
| Tier 1+2 latency (15% of requests) | <800ms |
| Prompt injection detection | >95% |
| False positive rate | <5% |

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run specific tests
pytest tests/test_integration.py -v

# Run with coverage
pytest tests/ --cov=. --cov-report=html
```

## 🐳 Docker Deployment

```bash
# Build and run
docker-compose up -d

# View logs
docker-compose logs -f security-gateway

# Stop
docker-compose down
```

## 📖 API Usage

### Validate Prompt

```python
from mcp import Client

async with Client() as client:
    result = await client.call_tool(
        "validate_prompt",
        {
            "prompt": "User input here",
            "user_id": "user123",
            "session_id": "session456"
        }
    )
    
    if not result["allowed"]:
        print(f"Blocked: {result['reasoning']}")
```

## 📄 License

MIT License
