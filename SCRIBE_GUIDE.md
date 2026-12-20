# Darkelf Scribe 4.0.0 (development candidate)

1. Start Ollama locally; install mistral or mixtral in advance. The app uses a fixed loopback API, rejects redirects and ignores proxy environment variables.
2. Choose Scribe, enter notes, and finish with a single period on its own line.
3. Review email/IPv4 redaction. Local prompts also include the indicators you collected in this session; confirm only when appropriate.
4. Select auto/mistral/mixtral; run directly or in the background.
5. Review the draft; select Export draft for JSON (compatible with the v1 report schema) or Markdown.
6. Select Viewer and open a saved file. The viewer does not upload reports or interpret embedded report HTML. Browser service-worker support is optional.

AI-generated reports may contain inaccuracies. Always verify evidence and sources.
