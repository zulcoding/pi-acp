import io, json, queue, threading, unittest
from types import SimpleNamespace
from acp import ACPClient, PromptBlocked
OPTS=[dict(id='model',category='model',currentValue='opus',options=[dict(value='opus'),dict(value='sonnet')]),
      dict(id='effort',category='thought_level',currentValue='default',options=[dict(value='high'),dict(value='max')])]
class T(unittest.TestCase):
 def client(self, supported=True, thought='max'):
  c=ACPClient('claude',{},io.StringIO(),thought_level=thought)
  c.capabilities={'sessionCapabilities':{'options':{}}} if supported else {'sessionCapabilities':{'list':{}}}
  return c
 def test_probe_and_initial_entries(self):
  c=self.client(); calls=[]
  def req(m,p,t):
   calls.append((m,p)); return dict(configOptions=OPTS) if m=='session/options' else dict(sessionId='s1',configOptions=[dict(id='model',currentValue='sonnet'),dict(id='effort',currentValue='max')])
  c.request=req; c.new_session('/tmp','sonnet',30)
  self.assertEqual([m for m,_ in calls],['session/options','session/new'])
  self.assertEqual(calls[1][1]['configOptions'],[dict(configId='model',value='sonnet'),dict(configId='effort',value='max')])
  self.assertEqual(c.session_model['verification_source'],'session_options_setup')
  self.assertTrue(c.session_model['thought_level_verified'])
 def test_setup_ignored_entry_fail_closed(self):
  c=self.client(thought=None)
  c.request=lambda m,p,t: dict(configOptions=OPTS) if m=='session/options' else dict(sessionId='s1',configOptions=[dict(id='model',currentValue='opus')])
  with self.assertRaises(ValueError): c.new_session('/tmp','sonnet',30)
 def test_unsupported_never_calls_options(self):
  c=self.client(supported=False,thought=None); calls=[]
  def req(m,p,t):
   calls.append(m)
   return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='opus',options=[])]) if m=='session/new' else dict(configOptions=[dict(id='model',currentValue='sonnet')])
  c.request=req; c.new_session('/tmp','sonnet',30)
  self.assertNotIn('session/options',calls); self.assertFalse(c.session_model['session_options_supported'])
 def test_unlisted_value_falls_back_to_setter(self):
  c=self.client(thought=None); calls=[]
  def req(m,p,t):
   calls.append((m,p))
   if m=='session/options': return dict(configOptions=OPTS)
   if m=='session/new': return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='opus',options=[])])
   return dict(configOptions=[dict(id='model',currentValue='glm/custom')])
  c.request=req; c.new_session('/tmp','glm/custom',30)
  self.assertNotIn('configOptions',calls[1][1]); self.assertEqual(calls[2][0],'session/set_config_option')
 def test_model_setter_resets_thought_deferred_and_verified(self):
  # Model unlisted -> model setter path; thought must be deferred until after
  # the model setter (which resets effort), then set+verified against latest.
  c=self.client(); calls=[]
  def req(m,p,t):
   calls.append((m,p))
   if m=='session/options': return dict(configOptions=OPTS)
   if m=='session/new': return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='opus',options=[]),dict(id='effort',currentValue='max')])
   if p.get('configId')=='model': return dict(configOptions=[dict(id='model',currentValue='glm/custom'),dict(id='effort',currentValue='default')])
   return dict(configOptions=[dict(id='effort',currentValue='max')])
  c.request=req; c.new_session('/tmp','glm/custom',30)
  self.assertNotIn('configOptions',calls[1][1])  # thought deferred, not sent at setup
  setters=[p.get('configId') for m,p in calls if m=='session/set_config_option']
  self.assertEqual(setters,['model','effort'])  # thought set after model setter
  self.assertTrue(c.session_model['thought_level_verified'])
  self.assertEqual(c.session_model['thought_verification_source'],'setter_response')
 def test_setup_omits_sent_thought_id_verified_fallback(self):
  c=self.client(); calls=[]
  def req(m,p,t):
   calls.append((m,p))
   if m=='session/options': return dict(configOptions=OPTS)
   if m=='session/new': return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='sonnet')])  # effort omitted
   return dict(configOptions=[dict(id='effort',currentValue='max')])
  c.request=req; c.new_session('/tmp','sonnet',30)
  self.assertEqual(calls[1][1]['configOptions'],[dict(configId='model',value='sonnet'),dict(configId='effort',value='max')])
  self.assertEqual(calls[2][0],'session/set_config_option'); self.assertEqual(calls[2][1]['configId'],'effort')
  self.assertTrue(c.session_model['thought_level_verified'])
  self.assertEqual(c.session_model['thought_option_id'],'effort')
 def test_setup_omits_sent_thought_id_unverified_fallback_fails_closed(self):
  c=self.client()
  def req(m,p,t):
   if m=='session/options': return dict(configOptions=OPTS)
   if m=='session/new': return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='sonnet')])
   return dict(configOptions=[])  # setter ack without verified report
  c.request=req
  with self.assertRaises(ValueError): c.new_session('/tmp','sonnet',30)

class AtomicEvidence(unittest.TestCase):
 def test_new_and_load_reject_conflicting_setup_or_setter_reports(self):
  good = [dict(id='model', currentValue='sonnet'), dict(id='effort', currentValue='max')]
  wrong_model = [dict(id='model', currentValue='opus'), good[1]]
  for method in ('new_session', 'load_session'):
   for setup, setter in (
    (dict(configOptions=good, models=dict(currentModelId='opus')), None),
    (dict(configOptions=good+[dict(id='model', currentValue='opus')]), None),
    (dict(configOptions=good+[dict(id='model', currentValue=None)]), None),
    (dict(configOptions=good+[dict(id='reasoning', currentValue='high')]), None),
    (dict(configOptions=good, modes=dict(currentModeId='high')), None),
    (dict(configOptions=good[:1]), dict(configOptions=wrong_model)),
    (dict(configOptions=good[:1]), dict(configOptions=good, currentModeId='high')),
    (dict(configOptions=good[:1]), dict(configOptions=good, currentModelId='opus')),
    (dict(configOptions=good[:1]), dict(configOptions=good[1:])),
   ):
    with self.subTest(method=method, setup=setup, setter=setter):
     c=ACPClient('pi',{},io.StringIO(),thought_level='max')
     c.capabilities={'loadSession':True, 'sessionCapabilities':{'options':{}}}
     calls=[]
     def request(m,p,t):
      calls.append(m)
      if m=='session/options': return dict(configOptions=OPTS)
      if m in ('session/new','session/load'): return dict(setup,sessionId='s1')
      return setter
     c.request=request
     args=('/tmp','sonnet',30) if method=='new_session' else ('s1','/tmp','sonnet',30)
     with self.assertRaises(ValueError): getattr(c,method)(*args)
     self.assertFalse(c.session_model.get('model_verified'))
     self.assertNotIn('session/prompt',calls)

 def test_codex_legacy_effort_suffix_does_not_mask_a_different_base_model(self):
  c=ACPClient('codex',{},io.StringIO())
  cfg=[dict(id='model',currentValue='good')]
  self.assertEqual(c._reported_model(dict(configOptions=cfg,currentModelId='good[high]')),'good')
  with self.assertRaisesRegex(ValueError,'contradictory'):
   c._reported_model(dict(configOptions=cfg,currentModelId='other[high]'))

 def test_reader_binds_implicit_load_identity_before_following_snapshot(self):
  wire = queue.Queue()
  processed = threading.Event()
  c = ACPClient('pi', {}, io.StringIO(), thought_level='max')
  c.capabilities = {'loadSession': True, 'sessionCapabilities': {'options': {}}}
  c.proc = SimpleNamespace(stdout=iter(wire.get, None))
  handle = c._handle_notification
  def notification(msg):
   handle(msg)
   processed.set()
  c._handle_notification = notification
  def send(msg, deadline):
   method = msg['method']
   if method == 'session/options':
    result = dict(configOptions=OPTS)
   else:
    self.assertEqual(method, 'session/load')
    self.assertEqual(msg['params']['sessionId'], 's1')
    result = dict(configOptions=[dict(id='model', currentValue='sonnet'), dict(id='effort', currentValue='max')])
   wire.put(json.dumps(dict(jsonrpc='2.0', id=msg['id'], result=result)))
   if method == 'session/load':
    wire.put(json.dumps(dict(jsonrpc='2.0', method='session/update', params=dict(sessionId='s1', update=dict(
     sessionUpdate='config_option_update', configOptions=[dict(id='model', currentValue='different-model'),
                                                          dict(id='effort', currentValue='max')])))))
    self.assertTrue(processed.wait(2), 'reader did not handle the update before setup continued')
  c._send = send
  reader = threading.Thread(target=c._reader, daemon=True)
  reader.start()
  try:
   with self.assertRaisesRegex(RuntimeError, 'contradictory models'):
    c.load_session('s1', '/tmp', 'sonnet', 10)
   self.assertEqual(c.session_id, 's1')
   self.assertFalse(c.session_model.get('model_verified'))
  finally:
   wire.put(None)
   reader.join(2)
   self.assertFalse(reader.is_alive())

 def test_load_response_cannot_rebind_session_identity(self):
  c = ACPClient('pi', {}, io.StringIO())
  c.capabilities = {'loadSession': True}
  c.request = lambda *args: {'sessionId': 'different-session'}
  with self.assertRaisesRegex(ValueError, 'different session identity'):
   c.load_session('s1', '/tmp', 'sonnet', 10)

 def test_later_verified_setter_response_supersedes_older_setup_snapshot(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  c.capabilities={'sessionCapabilities':{'options':{}}}
  c.session_options_supported=False; c.pre_session_options=None
  def request(m,p,t):
   if m=='session/options': return dict(configOptions=OPTS)
   if m=='session/new': return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='base')])
   if p.get('configId')=='model':
    c._setup_evidence.append((0,'update',dict(sessionUpdate='config_option_update',configOptions=[
     dict(id='model',currentValue='base'),dict(id='effort',currentValue='low')])))
    return dict(configOptions=[dict(id='model',currentValue='gpt-6.2-sol')])
   return dict(configOptions=[dict(id='model',currentValue='gpt-6.2-sol'),dict(id='effort',currentValue='high')])
  c.request=request; c.new_session('/tmp','gpt-6.2-sol',30)
  self.assertTrue(c.session_model['thought_level_verified'])
  self.assertEqual(c.config_snapshot()['effort'],'high')

 def test_both_effort_aliases_low_then_mode_high_stays_blocked_until_snapshot(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  audit=dict(effective='gpt-6.2-sol',thought_option_id='effort',thought_option_ids=['effort'])
  c.live_config={'model':'gpt-6.2-sol','effort':'high'}
  c._apply_config_update_locked(dict(sessionUpdate='config_option_update',configOptions=[
   dict(id='model',currentValue='gpt-6.2-sol'),dict(id='effort',currentValue='low'),
   dict(id='reasoning_effort',currentValue='low')]),audit)
  c._apply_config_update_locked(dict(sessionUpdate='current_mode_update',currentModeId='high'),audit)
  self.assertEqual(c.config_snapshot(),{})
  c._apply_config_update_locked(dict(sessionUpdate='config_option_update',configOptions=[
   dict(id='model',currentValue='gpt-6.2-sol'),dict(id='effort',currentValue='high'),
   dict(id='reasoning_effort',currentValue='high')]),audit)
  self.assertEqual(c.config_snapshot().get('effort'),'high')

 def test_custom_thought_alias_survives_conflict_and_requires_full_snapshot(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  audit=dict(thought_option_id='effort', thought_option_ids=['effort'])
  def snapshot(effort, alias=None, category=False):
   options=[dict(id='model',currentValue='gpt-6.2-sol'),dict(id='effort',currentValue=effort)]
   if alias is not None:
    option=dict(id='thinking',currentValue=alias)
    if category: option['category']='thought_level'
    options.append(option)
   c._apply_config_update_locked(dict(sessionUpdate='config_option_update',configOptions=options),audit)
  def mode_high():
   c._apply_config_update_locked(dict(sessionUpdate='current_mode_update',currentModeId='high'),audit)

  snapshot('low','low',category=True)
  mode_high()
  with self.subTest(case='mode only changes canonical ID'):
   self.assertEqual(c.config_snapshot(),{})
  # Discover a new custom alias in an already-conflicting snapshot.
  audit['thought_option_ids']=['effort']
  snapshot('high','low',category=True)
  mode_high()
  with self.subTest(case='mode cannot repair conflicting snapshot'):
   self.assertEqual(c.config_snapshot(),{})
   c.session_model=audit
   def unexpected_send(*args):
    self.fail('inconsistent thought evidence reached the wire')
   c._send=unexpected_send
   with self.assertRaises(PromptBlocked): c.prompt_turn('not sent',10)
  snapshot('high')
  with self.subTest(case='subset cannot erase discovered alias'):
   self.assertEqual(c.config_snapshot(),{})
  snapshot('high','low')
  mode_high()
  with self.subTest(case='known alias is recognized without category'):
   self.assertEqual(c.config_snapshot(),{})
  snapshot('high','high')
  self.assertEqual(c.config_snapshot().get('effort'),'high')
  self.assertEqual(audit.get('thought_option_ids'),['effort','thinking'])

 def test_discovery_ids_cannot_be_dropped_by_setup_or_setters(self):
  model=dict(id='model',currentValue='gpt-6.2-sol')
  effort=dict(id='effort',currentValue='high')
  alias=dict(id='thinking',category='thought_level',currentValue='high')
  for stage in ('pre-session','setup','model setter'):
   with self.subTest(stage=stage):
    c=ACPClient('pi',{},io.StringIO(),thought_level='high')
    c.capabilities={'sessionCapabilities':{'options':{}}}
    def request(m,p,t):
     if m=='session/options':
      return dict(configOptions=[effort,alias] if stage=='pre-session' else [effort])
     if m=='session/new':
      return dict(sessionId='s1',configOptions=[model,effort,alias] if stage=='setup' else [model,effort])
     if p['configId']=='model' and stage=='model setter':
      return dict(configOptions=[model,dict(effort,currentValue='low'),dict(alias,currentValue='low')])
     return dict(configOptions=[model,effort])
    c.request=request
    with self.assertRaises(ValueError): c.new_session('/tmp','gpt-6.2-sol',30)
    self.assertFalse(c.session_model.get('thought_level_verified'))

 def test_duplicate_thought_discovery_with_conflicting_values_fails_closed(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  c.capabilities={'sessionCapabilities':{'options':{}}}
  model=dict(id='model',currentValue='sonnet',options=[dict(value='sonnet')])
  thought=dict(id='thinking',category='thought_level',currentValue='high',options=[dict(value='high')])
  def request(m,p,t):
   if m=='session/options':
    return dict(configOptions=[model,thought,dict(id='thinking',currentValue='low')])
   return dict(sessionId='s1',configOptions=[model,thought])
  c.request=request
  with self.assertRaises(ValueError): c.new_session('/tmp','sonnet',30)
  self.assertFalse(c.session_model.get('thought_level_verified'))

 def test_setup_replays_later_complete_snapshot_without_changing_canonical_id(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  c.capabilities={'sessionCapabilities':{'options':{}}}
  options=[dict(id='model',currentValue='sonnet'),dict(id='effort',currentValue='high')]
  def request(m,p,t):
   if m=='session/options': return dict(configOptions=OPTS)
   c._setup_updates.extend(dict(sessionUpdate='config_option_update',configOptions=cfg) for cfg in (
    options+[dict(id='thinking',category='thought_level',currentValue='high')],
    options,
    options+[dict(id='thinking',currentValue='high')],
   ))
   return dict(sessionId='s1',configOptions=options)
  c.request=request
  c.new_session('/tmp','sonnet',30)
  self.assertEqual(c.session_model['thought_option_id'],'effort')
  self.assertEqual(c.session_model['thought_option_ids'],['effort','thinking'])
  self.assertEqual(c.config_snapshot().get('thinking'),'high')

 def test_setter_response_and_conflicting_snapshot_batch_is_wire_ordered(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  c._setup_pending=True
  c.session_id='s1'
  c._reader_sequence=10
  c.pending={1:[threading.Event(),None,None,None,'session/set_model',None,None]}
  wire=queue.Queue()
  c.proc=SimpleNamespace(stdout=iter(wire.get,None))
  reader=threading.Thread(target=c._reader,daemon=True); reader.start()
  try:
   wire.put(json.dumps(dict(jsonrpc='2.0',id=1,result=dict(
    models=dict(currentModelId='gpt-6.2-sol'),configOptions=[dict(id='effort',currentValue='high')]))))
   wire.put(json.dumps(dict(jsonrpc='2.0',method='session/update',params=dict(sessionId='s1',update=dict(
    sessionUpdate='config_option_update',configOptions=[dict(id='model',currentValue='different-model'),
     dict(id='effort',currentValue='high')])))))
   # Reader sequence is assigned at receipt, before request waiter scheduling.
   import time
   deadline=time.monotonic()+2
   while time.monotonic()<deadline:
    with c.lock:
     ready=len(c._setup_evidence)==2
    if ready: break
    time.sleep(.001)
   with c.lock:
    evidence=list(c._setup_evidence)
   self.assertEqual([x[0] for x in evidence],[11,12])
   self.assertEqual([x[1] for x in evidence],['setter','update'])
  finally:
   wire.put(None); reader.join(2)
   self.assertFalse(reader.is_alive())

 def test_setter_replay_preserves_legacy_model_aliases(self):
  for field in ('currentModelId','models'):
   c=ACPClient('pi',{},io.StringIO(),thought_level='high')
   c.capabilities={'sessionCapabilities':{'options':{}}}
   c.session_options_supported=False; c.pre_session_options=None
   def request(m,p,t):
    if m=='session/new': return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='base')])
    model=dict(currentModelId='gpt-6.2-sol') if field=='currentModelId' else dict(models=dict(currentModelId='gpt-6.2-sol'))
    return dict(model,configOptions=[dict(id='effort',currentValue='high')])
   c.request=request
   c.new_session('/tmp','gpt-6.2-sol',30)
   self.assertTrue(c.session_model['thought_level_verified'])
   self.assertEqual(c.config_snapshot().get('model'),'gpt-6.2-sol')

 def test_setup_mode_update_preserves_verified_high_baseline_and_low_blocks(self):
  c=ACPClient('pi',{},io.StringIO(),thought_level='high')
  c.capabilities={'sessionCapabilities':{'options':{}}}
  c.request=lambda m,p,t: dict(configOptions=OPTS) if m=='session/options' else dict(
   sessionId='s1',configOptions=[dict(id='model',currentValue='sonnet'),dict(id='effort',currentValue='high')])
  c.new_session('/tmp','sonnet',30)
  audit=c.session_model
  c._apply_config_update_locked(dict(sessionUpdate='current_mode_update',currentModeId='high'),audit)
  self.assertEqual(c.config_snapshot().get('effort'),'high')
  c._apply_config_update_locked(dict(sessionUpdate='current_mode_update',currentModeId='low'),audit)
  self.assertNotEqual(c.config_snapshot().get('effort'),'high')

 def test_setup_snapshot_conflict_in_same_batch_fails_before_prompt(self):
  for method in ('new_session', 'load_session'):
   with self.subTest(method=method):
    c=ACPClient('pi',{},io.StringIO(),thought_level='max')
    c.capabilities={'loadSession':True, 'sessionCapabilities':{'options':{}}}
    c.session_options_supported=True
    c.pre_session_options=OPTS
    calls=[]
    def request(m,p,t):
     calls.append(m)
     if m=='session/options': return dict(configOptions=OPTS)
     if m in ('session/new','session/load'):
      c._setup_pending=True
      c.session_id='s1'
      c._setup_updates.append(dict(sessionUpdate='config_option_update', configOptions=[
       dict(id='model',currentValue='other'),dict(id='effort',currentValue='max')]))
      return dict(sessionId='s1',configOptions=[dict(id='model',currentValue='sonnet'),
                                               dict(id='effort',currentValue='max')])
     raise AssertionError('unexpected setter or prompt')
    c.request=request
    args=('/tmp','sonnet',30) if method=='new_session' else ('s1','/tmp','sonnet',30)
    with self.assertRaises(RuntimeError): getattr(c,method)(*args)
    self.assertFalse(c.session_model.get('model_verified'))
    self.assertNotIn('session/prompt',calls)

if __name__=='__main__': unittest.main()
