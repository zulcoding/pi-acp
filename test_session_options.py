import io, unittest
from acp import ACPClient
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
if __name__=='__main__': unittest.main()
