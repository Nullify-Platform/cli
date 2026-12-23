### Breaking

- A command group refuses a subcommand that it does not have: `nullify api admin no-such-command` and `nullify firewall no-such-command` print an error that names the unknown command, and exit with 4. Before, they printed the help of the group and exited with 0, so a script that called a removed or misspelled command looked successful. If a script now fails, correct or remove that command. A group with no subcommand, for example `nullify api`, still prints its help and exits with 0.
