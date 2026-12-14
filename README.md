# AI Prompt Sanitizer

A small, local, dependency-free Python tool that redacts common secrets and
personal data before you paste text into an AI assistant, issue tracker, or
support chat.

It detects common API-key shapes, assigned passwords/tokens, JWTs, private
keys, email addresses, phone-like numbers, and payment-card numbers that pass
the Luhn check. Everything runs on your machine; no text is uploaded.

## Use

```bash
python3 prompt_sanitizer.py notes.txt --report
python3 prompt_sanitizer.py notes.txt -o notes.safe.txt
cat notes.txt | python3 prompt_sanitizer.py
```

Example:

```text
Contact me@example.com, token=EXAMPLE
```

becomes:

```text
Contact [REDACTED_EMAIL], token=[REDACTED_SECRET]
```

## Test

```bash
python3 -m unittest -v
```

## Limits

This is a safety net based on patterns, not a guarantee. Names, addresses,
unusual identifiers, and context can still identify someone. Always read the
redacted output before sharing it, and rotate any real secret that was already
exposed.

## License

MIT
