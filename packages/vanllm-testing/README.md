# vanllm-testing

Shared test infrastructure for VanLLM services: pytest fixtures, deterministic
data factories, and in memory mock clients for the guardrail, litellm, and
management services.

Import the fixtures via a conftest plugin in each service:

```python
pytest_plugins = ["vanllm_testing.fixtures"]
```
