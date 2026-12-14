# SPDX-License-Identifier: Apache-2.0

# A global webhook by id, a repository's as <repository>/<id>. The secret stays empty until you set it.
terraform import stashyard_webhook.audit 7
terraform import stashyard_webhook.builds builds/8
