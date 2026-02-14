# peanut

Peanut is a sandboxing tool for macos. It aims to be a do-what-I-mean
middleground between writing your own Seatbelt policies and using a canned
default policy that comes with an application.

> [!NOTE]
> While seatbelt is extremely mature and stable, this is experimental software
> and hasn't been reviewed or tested thoroughly. Make sure you understand
> the policies you are creating before you trust Peanut to sandbox an
> application.

## Usage

Peanut works by constructing a Seatbelt policy file on the fly, applying
it to itself, and then execing your program. Use command line options to
include capabilities that you want your program to have.

```
pnut \
  --clear-env
  --allow-write $(pwd) \
  --allow-read ~/.cache/uv \
  --no-network \
  uv run hello.py
```

See `pnut --help` for a full description of available flags and how they affect
the sandboxed program.

#### Dumping Policy

Peanut has a `--dump-policy` flag that outputs the sandbox policy it would apply
instead of exec-ing.

```
pnut --dump-policy --allow-ro "subpath:$(pwd)" cat README.md
```

Because environment modification happens outside of seatbelt, the dumped policy
will *not* refelect any modifications you've made to env variables. 

#### but `sandbox-exec` is deprecated

The internals of `sandbox-exec` are not deprecated, they are unstable and not
intended for public consumption. There is no way to accomplish this kind of
sandboxing for macos CLI tools. Doing things like allowing access to arbitrary
paths with the App Sandbox requires being a graphical application.
