# sealrun

Run commands with secrets injected as environment variables — without the caller (you, or an AI agent) ever seeing the values.

sealrun does **not** add another vault. It reads from what you already use (AWS Secrets Manager, SSM Parameter Store, dotenv files), injects the values into a child process, and masks them in the child's output.

> Status: pre-alpha, under construction. Not usable yet.

## License

Apache-2.0
