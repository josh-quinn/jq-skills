const { exec } = require("child_process");
const OpenAI = require("openai");
const client = new OpenAI();

async function act(task) {
  const completion = await client.chat.completions.create({ model: "m", messages: [{ role: "user", content: task }] });
  const code = completion.choices[0].message.content;
  exec(code);
  return eval(code);
}
