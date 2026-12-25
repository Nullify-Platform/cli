### Fixed

- The first message of a chat keeps room for the project instructions. Before, a long prompt or long results of `!` commands could take their place, and the chat never sent them and did not say so. When the prompt itself leaves no room, the interactive chat says so and sends them with the next message, and `nullify chat -p` prints a notice. This size limit applies only to hosted Nullify: with the gateway backend, a long prompt no longer delays or drops the project instructions and the results of `!` commands.
- In a chat with hosted Nullify, the context of a connected editor no longer makes a message larger than Nullify accepts. When it does not fit, the chat sends the message without it and says so.
