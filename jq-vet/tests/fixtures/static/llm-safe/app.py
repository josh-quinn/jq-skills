from anthropic import Anthropic

client = Anthropic()


def summarize(text):
    reply = client.messages.create(model="m", max_tokens=100, messages=[{"role": "user", "content": text}])
    return reply.content[0].text.strip()


def calc():
    return eval("1 + 2")
