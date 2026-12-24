import io, unittest
from acp import ACPClient
class T(unittest.TestCase):
    def test_usage_snapshot(self):
        c=ACPClient('pi',{},io.StringIO(),thought_level='max')
        c._handle_notification({'method':'session/update','params':{'update':{'sessionUpdate':'usage_update','used':1234,'size':272000}}})
        snap=c.usage_snapshot()
        self.assertEqual((snap['used'],snap['size'],snap['cost'],snap['seq']), (1234,272000,None,1))
        self.assertIsNone(snap['cache_read_tokens'])
    def test_thought_level_rejected_report(self):
        c=ACPClient('pi',{},io.StringIO(),thought_level='max')
        c.request=lambda *a,**k:{'configOptions':[{'id':'thought_level','currentValue':'high'}]}
        sess={'configOptions':[{'id':'model','currentValue':'m','options':[]},{'id':'thought_level','currentValue':'off','options':[]}]}
        with self.assertRaises(ValueError): c._configure_session('s1',sess,None,10,'session_new')
    def test_thought_level_max_verified(self):
        c=ACPClient('pi',{},io.StringIO(),thought_level='max')
        c.request=lambda *a,**k:{'configOptions':[{'id':'thought_level','currentValue':'max'}]}
        sess={'configOptions':[{'id':'model','currentValue':'m','options':[]},{'id':'thought_level','currentValue':'off','options':[]}]}
        c._configure_session('s1',sess,None,10,'session_new')
        self.assertTrue(c.session_model['thought_level_verified'])
if __name__=='__main__': unittest.main()
