"""Hard-coded key tests. Run: python3 test_examples.py"""
from scanner import scan_line

# Fake keys are built dynamically so this file contains no real-looking secret.
FAKE_OPENAI = "sk-" + "A" * 32
FAKE_AWS = "AKIA" + "B" * 16

def rules(line):
    return [r for r, _sev, _msg in scan_line(line)]

def main():
    assert "MG001" in rules('client = OpenAI(api_key="' + FAKE_OPENAI + '")')
    assert "MG001" in rules('aws_key = "' + FAKE_AWS + '"')
    assert "MG001" in rules('password = "hunter2-hunter2"')
    assert rules('api_key = os.environ["OPENAI_API_KEY"]') == []
    assert rules('api_key = "your-api-key-here"') == []
    print("PASS: hard-coded key detection (MG001), env var and placeholder clean")

if __name__ == "__main__":
    main()
