# Voice wake/stop model licences

The wake and stop detectors use the openWakeWord method: a frozen speech
embedding model followed by a small locally trained classifier.

## Used components

| Component | Source | Licence |
| --- | --- | --- |
| openWakeWord code and `melspectrogram.onnx` | https://github.com/dscripka/openWakeWord (release v0.5.1) | Apache-2.0 (repository `LICENSE`) |
| `embedding_model.onnx` (Google `speech_embedding`) | re-implemented by openWakeWord from https://tfhub.dev/google/speech_embedding/1 (release v0.5.1) | Apache-2.0 (stated in openWakeWord README and upstream TF Hub page) |
| Atlas wake/stop classifier weights | Trained locally by `train_wake_oww` | Project-owned |

## Files installed

`~/.local/share/atlas/models/voice/openwakeword/melspectrogram.onnx` and
`embedding_model.onnx` are downloaded from:

- https://github.com/dscripka/openWakeWord/releases/download/v0.5.1/melspectrogram.onnx
- https://github.com/dscripka/openWakeWord/releases/download/v0.5.1/embedding_model.onnx

The openWakeWord Apache-2.0 licence text is at
https://github.com/dscripka/openWakeWord/blob/main/LICENSE.

No openWakeWord pre-trained wake-word classifier is used. Only the frozen
feature backbone is used; the `hey-atlas` and `atlas-stop` classifiers are
trained from this project's audio data.
