# Dissector Specifications

This document describes:

- the list of AECP packets that the diagnostics dissector should analyze,
- the fields added to the protocol dissector,
- the rules applied to display logic and errors detection.

1. [Any AECP packet](#any-aecp-packet)
1. [AECP commands](#aecp-commands)
1. [AECP responses](#aecp-responses)

## Any AECP packet

### Expected information in the packet

| Field                | Protocol         | Description                                    |
| -------------------- | ---------------- | ---------------------------------------------- |
| timestamp            | -                | Frame timestamp in the capture file            |
| message_type         | IEEE 1722.1 AECP | Type of the AECP message                       |
| target_entity_id     | IEEE 1722.1 AECP | ID of the target entity                        |
| controller_entity_id | IEEE 1722.1 AECP | ID of the controller entity                    |
| sequence_id          | IEEE 1722.1 AECP | Controller's commands incrementing sequence ID |

### Dissector fields

| Field                                      | Display name                 | Field Type          |
| ------------------------------------------ | ---------------------------- | ------------------- |
| `aecp_diagnostics.conversation`            | AECP Conversation            | Number (generated)  |
| `aecp_diagnostics.conversation_has_errors` | AECP Conversation has errors | Boolean (generated) |
| `aecp_diagnostics.has_errors`              | Has errors                   | Boolean (generated) |

### Dissector rules

#### Rules for `aecp_diagnostics.conversation`

Displays the conversation index. A conversation is a collection of AECP messages that share the same Target Entity ID, Controller Entity ID, and Sequence ID, with consecutive messages having a timestamp difference lower than 2 seconds.

#### Rules for `aecp_diagnostics.conversation_has_errors`

Set to true when at least one error was detected in the conversation.

#### Rules for `aecp_diagnostics.has_errors`

This field is not displayed in the packet tree but can be used in packet filters.

Its value is set to true when at least one error was detected in the packet.

## AECP commands

### Expected information in the packet

> Same as [Any AECP packet](#any-aecp-packet)

### Dissector fields

| Field                                                 | Display name                    | Field Type          |
| ----------------------------------------------------- | ------------------------------- | ------------------- |
| `aecp_diagnostics.response`                           | Response                        | Frame number        |
| `aecp_diagnostics.is_retry_command`                   | Is Retry Command                | Boolean (generated) |
| `aecp_diagnostics.is_timeout`                         | Is Timeout                      | Boolean (generated) |
| `aecp_diagnostics.is_suspected_slow`                  | Is Suspected Slow               | Boolean (generated) |
| `aecp_diagnostics.expert.is_unexpected_retry_command` | Is unexpected retry error       | Expert              |
| `aecp_diagnostics.expert.has_missing_retry_command`   | Has missing retry command error | Expert              |

### Dissector rules

#### Rules for `aecp_diagnostics.response`

Displays the frame number of the associated response, as a clickable link in the Wireshark packet details.

The association algorithm is described in the [associated_response_frame_number](#associated_response_frame_number) section below.

#### Rules for `aecp_diagnostics.is_retry_command`

Set to true if and only if at least one previous command exists in the same conversation.

#### Rules for `aecp_diagnostics.is_timeout`

Set to true when no response has been detected in the capture within 250 ms after the command.

A response to a command is defined as a response with the same Controller Entity ID and Sequence ID (as determined by the conversation feature) that is visible after the command in the capture. If no such response is detected within 250 ms after the command, the `is_timeout` flag is set to true.

#### Rules for `aecp_diagnostics.is_suspected_slow` (command)

Set to true when the command is a retry (not the first command in the conversation) and a preceding command in the same conversation already received a response within 250 ms. This indicates the controller is suspected to be slow: it received a timely response but still sent a retry.

#### Rules for `aecp_diagnostics.expert.is_unexpected_retry_command`

Set to true if at least one preceding command received a response in time (<= 250 ms), or if a previous command exists and the timestamp difference with the previous command is lower than 250 ms.

#### Rules for `aecp_diagnostics.expert.has_missing_retry_command`

A command initiated by a controller that has not received a response within 250 ms should be retried once by the controller. If in such condition there is no retry command in the capture (within the analysis window around the original command), then this expert field is set to true on the original command.

This field does not apply to retry commands, only to the first command in a conversation.

Set to true if and only if:

- the command has no associated response
- the command is not an unexpected retry command
- and there are no following commands

## AECP responses

### Expected information in the packet

> Same as [Any AECP packet](#any-aecp-packet)

### Dissector fields

| Field                                            | Display name                 | Field Type          |
| ------------------------------------------------ | ---------------------------- | ------------------- |
| `aecp_diagnostics.command`                       | Command                      | Frame number        |
| `aecp_diagnostics.response_time`                 | Response Time (ms)           | Float (generated)   |
| `aecp_diagnostics.is_suspected_slow`             | Is Suspected Slow            | Boolean (generated) |
| `aecp_diagnostics.expert.is_late_response`       | Late response error          | Expert              |
| `aecp_diagnostics.expert.is_unexpected_response` | Is unexpected response error | Expert              |

### Dissector rules

#### Rules for `aecp_diagnostics.command`

Displays the frame number of the associated command, as a clickable link in the Wireshark packet details.

The association algorithm is described in the [associated_command_frame_number](#associated_command_frame_number) section below.

#### Rules for `aecp_diagnostics.response_time`

Displays the response time in seconds, calculated as the timestamp difference between the response and the associated command.

#### Rules for `aecp_diagnostics.is_suspected_slow` (response)

Set to true when the response time exceeds 250 ms after the associated command. This indicates the responder is suspected to be slow in processing the command.

#### Rules for `aecp_diagnostics.expert.is_late_response`

This expert field is added to the tree with severity level set to Error when the response time exceeds 250 ms.

#### Rules for `aecp_diagnostics.expert.is_unexpected_response`

Set to true if and only if:

- the response has no associated command
- and the message is not an MVU message (MVU unexpected responses are detected by the MVU dissector, see `mvu.expert.unexpected_response`)
- and the Unsolicited Response flag is not set

---

## Association algorithms

### associated_response_frame_number

#### Rule

Directly implied by the associated commands of responses.

### associated_command_frame_number

#### Rule

If n>0 exists so that the response is immediately preceded by a group of n+1 commands then n responses:

- set to frame number of last command in that group
- remap the n+1 commands and responses with 1:1 rule

Else if immediately preceded by a command:

- set to frame number of the immediately preceding command

Else:

- set to nil

## Conversations

A conversation is a collection of AECP messages that are related.

Messages are related if:

- they have the same Target Entity ID
- they have the same Controller Entity ID
- they have the same Sequence ID
- consecutive messages have a timestamp difference lower than 2 seconds
