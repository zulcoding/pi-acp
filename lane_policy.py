"""Shared policy for the Pi wrapper and session daemon."""
import os

MAX_TOKENS = 272_000
CONTEXT_HEADROOM = 16_384
SEND_WAIT_GRACE = 120
PI_ROLES = {
    role: (os.environ.get(f'PI_ACP_{role.upper()}_MODEL', model),
           os.environ.get(f'PI_ACP_{role.upper()}_THOUGHT', 'high'))
    for role, model in (('sol', 'gpt-6.2-sol'), ('astra', 'gpt-6.3-astra'))
}

THOUGHT_OPTION_ALIASES = frozenset(('thought_level', 'effort', 'reasoning', 'reasoning_effort'))


def valid_thought_option_id(option_id):
    return (isinstance(option_id, str) and bool(option_id) and option_id == option_id.strip()
            and '\x00' not in option_id and option_id != 'model')


def is_thought_option(option):
    option_id = option.get('id')
    return (option.get('category') == 'thought_level'
            or (isinstance(option_id, str) and option_id in THOUGHT_OPTION_ALIASES))


def discover_thought_ids(options):
    # The ID of a category-tagged option remains a thought ID even when
    # later reports omit its category.
    return {o['id'] for o in options if isinstance(o, dict) and is_thought_option(o)
            and valid_thought_option_id(o.get('id'))}


def agreed_thought(values):
    values = list(values)
    if values and all(isinstance(v, str) and v and v == values[0] for v in values):
        return values[0]
    return None


def config_thought(config, audit):
    """Return a live thought value only for a proven ID and complete agreement."""
    canonical = audit.get('thought_option_id')
    known = audit.get('thought_option_ids')
    if (not valid_thought_option_id(canonical) or not isinstance(known, list)
            or not all(valid_thought_option_id(key) for key in known) or canonical not in known
            or not isinstance(config, dict)):
        return None
    ids = set(known) | (THOUGHT_OPTION_ALIASES & config.keys())
    return agreed_thought(config.get(key) for key in ids)


CONTINUE_PROMPT = (
    "The previous turn stopped at the output limit. Continue the task from where it stopped. "
    "Do not repeat completed tool actions or side effects. Verify the current state before any "
    "mutating action. If the task is already complete, say so briefly instead of redoing work."
)
RECOVERY_PROMPT = (
    "The previous turn failed. Inspect the current state and verify which actions actually took effect. "
    "Do not replay the original prompt or repeat completed or uncertain side effects. "
    "Continue only work you can verify is still needed and safe; if you cannot verify an effect, "
    "report it instead of retrying it."
)


def continuation_prompt(result):
    if result.get('cancel_requested') is True:
        return None
    proof = result.get('terminal_proof')
    if (result.get('stopReason') == 'max_tokens' and proof in (None, 'prompt_response')
            and result.get('error_class') in (None, 'none') and not result.get('error')):
        return CONTINUE_PROMPT
    if result.get('stopReason') == 'error':
        error = result.get('error_class')
        # Older daemons rewrote late refusal/end_turn replies as timeouts
        # with prompt_response proof. Only an actual cancel ACK is unambiguous.
        if ((error == 'timeout' and proof == 'cancel_ack')
                or (error == 'socket_error' and proof == 'prompt_response')):
            return RECOVERY_PROMPT
    return None


def valid_lane_permission(role, permission, scope):
    return (permission in ('deny', 'ask', 'allow') and scope in ('all', 'mutating')
            and not (role == 'astra' and (permission == 'allow'
                     or (permission == 'ask' and scope == 'mutating'))))
