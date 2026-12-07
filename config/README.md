# Local configuration

Appleworm keeps machine-specific inventory and provider settings outside Git.
Copy only the examples you need, then edit the untracked files locally:

```sh
cp config/examples/lab-resources.yaml config/lab-resources.yaml
cp config/examples/runtime.yaml config/runtime.yaml
cp config/examples/model-providers.json config/model-providers.json
```

The destination files are ignored so hostnames, addresses, local paths,
hardware inventory, and provider choices cannot be committed accidentally.
