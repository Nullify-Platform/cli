### Breaking

- The true/false options of `nullify api` commands refuse a value that is not true or false, and send nothing. Before, every value except `true` was sent as `false` without a message, so `--is-activated yes` listed the users without activated access. The accepted values are `true`, `t` and `1`, and `false`, `f` and `0`, also as `True` or `TRUE`. `True`, `TRUE`, `t`, `T` and `1` now mean true; before, they were sent as `false`. If a script now fails, pass `true` or `false`.
