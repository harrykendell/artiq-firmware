from artiq.experiment import *
from artiq.coredevice.exceptions import CacheError
from artiq.compiler.targets import CortexA9Target
from artiq.test.hardware_testbench import ExperimentCase


class _Cache(EnvExperiment):
    def build(self):
        self.setattr_device("core")
        self.setattr_device("core_cache")

    @kernel
    def get(self, key):
        return self.core_cache.get(key)

    @kernel
    def put(self, key, value):
        self.core_cache.put(key, value)

    @kernel
    def get_put(self, key, value):
        self.get(key)
        self.put(key, value)

    @rpc(flags={"async"})
    def record_recovery(self):
        self.recovered = True

    @rpc
    def barrier(self):
        pass

    @kernel
    def get_put_and_recover(self, key, value):
        try:
            self.get(key)
            self.put(key, value)
        except CacheError:
            self.record_recovery()
        self.barrier()


class CacheTest(ExperimentCase):
    def test_get_empty(self):
        exp = self.create(_Cache)
        self.assertEqual(exp.get("x1"), [])

    def test_put_get(self):
        exp = self.create(_Cache)
        exp.put("x2", [1, 2, 3])
        self.assertEqual(exp.get("x2"), [1, 2, 3])

    def test_replace(self):
        exp = self.create(_Cache)
        exp.put("x3", [1, 2, 3])
        exp.put("x3", [1, 2, 3, 4, 5])
        self.assertEqual(exp.get("x3"), [1, 2, 3, 4, 5])

    def test_borrow(self):
        exp = self.create(_Cache)
        if exp.core.target_cls == CortexA9Target:
            self.skipTest("Zynq port memory management does not need CacheError")
        exp.put("x4", [1, 2, 3])
        with self.assertRaises(CacheError):
            exp.get_put("x4", [])

    def test_borrow_error_followed_by_async_rpc(self):
        exp = self.create(_Cache)
        if exp.core.target_cls == CortexA9Target:
            self.skipTest("Zynq port memory management does not need CacheError")
        exp.recovered = False
        exp.put("x5", [1, 2, 3])
        exp.get_put_and_recover("x5", [4])
        self.assertTrue(exp.recovered)
        self.assertEqual(exp.get("x5"), [1, 2, 3])
