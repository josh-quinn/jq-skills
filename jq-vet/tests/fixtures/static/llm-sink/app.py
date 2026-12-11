import os
import subprocess

from anthropic import Anthropic

client = Anthropic()


def run_plan(task):
    reply = client.messages.create(model="m", max_tokens=100, messages=[{"role": "user", "content": task}])
    command = reply.content[0].text
    os.system(command)                       # model output straight into a shell
    subprocess.run(command, shell=True)
    return eval(command)
