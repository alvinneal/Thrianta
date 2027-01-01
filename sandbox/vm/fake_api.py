"""Plays the API of Anthropic or OpenAI for a real agent: no key, no cost, no network. Used by
vm/agent.py, and as a program by tests/install/vm: python3 -I fake_api.py PORT"""
import http.server, json, sys

STEPS = [("Bash", {"command": "python3 -m unittest 2>&1 | tail -n 3", "description": "Run the test"}),
         ("Write", {"file_path": "/workspace/NOTES.md", "content": "add() subtracted.\n"}),
         ("Bash", {"command": "sed -i 's/a - b/a + b/' calc.py && python3 -m unittest && git add -A && git commit -qm 'Fix add'",
                   "description": "Fix, test and commit"})]


class FakeApi(http.server.BaseHTTPRequestHandler):
    """Plays the model: asks for one tool after the other, then stops."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.reply("application/json", '{"object": "list", "data": [], "models": []}')

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if "/responses" in self.path:
            return self.for_codex(body)
        used = sum(b.get("type") == "tool_use" for m in body.get("messages", []) if m["role"] == "assistant"
                   for b in m["content"] if isinstance(b, dict))
        if body.get("tools") and used < len(STEPS):
            name, args = STEPS[used]
            block, stop = {"type": "tool_use", "id": f"toolu_{used:04}", "name": name, "input": args}, "tool_use"
        else:
            block, stop = {"type": "text", "text": "Done."}, "end_turn"
        usage = {"input_tokens": 1, "output_tokens": 1}
        message = {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", "x"),
                   "content": [block], "stop_reason": stop, "stop_sequence": None, "usage": usage}
        if not body.get("stream"):
            return self.reply("application/json", json.dumps(message))
        if stop == "tool_use":
            empty, delta = {**block, "input": {}}, {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            empty, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": block["text"]}
        events = [{"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
                  {"type": "content_block_start", "index": 0, "content_block": empty},
                  {"type": "content_block_delta", "index": 0, "delta": delta},
                  {"type": "content_block_stop", "index": 0},
                  {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": usage},
                  {"type": "message_stop"}]
        self.reply("text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events))

    def for_codex(self, body):
        """The same as OpenAI's API has it, for Codex. It has no tool to write a file with, but a shell."""
        used = sum(i.get("type") == "function_call" for i in body["input"])
        arguments = {"exec_command": lambda c: {"cmd": c}, "shell_command": lambda c: {"command": c},
                     "shell": lambda c: {"command": ["bash", "-lc", c]}}
        name = next((t["name"] for t in body.get("tools", []) if t.get("name") in arguments), None)
        if used < len(STEPS) and name:
            step = STEPS[used][1]
            command = step.get("command") or f"printf 'add() subtracted.\\n' >{step['file_path']}"
            item = {"type": "function_call", "id": f"fc_{used}", "call_id": f"call_{used}", "name": name,
                    "arguments": json.dumps(arguments[name](command))}
        else:
            text = "Done." if name else f"No known tool: {[t.get('name', t['type']) for t in body.get('tools', [])]}"
            item = {"type": "message", "id": "msg_1", "role": "assistant", "content": [{"type": "output_text", "text": text}]}
        usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}
        events = [{"type": "response.created", "response": {"id": f"resp_{used}"}},
                  {"type": "response.output_item.done", "output_index": 0, "item": item},
                  {"type": "response.completed", "response": {"id": f"resp_{used}", "usage": usage}}]
        self.reply("text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events))

    def reply(self, kind, text):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), FakeApi).serve_forever()
