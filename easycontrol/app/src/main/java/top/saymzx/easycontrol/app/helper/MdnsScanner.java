package top.saymzx.easycontrol.app.helper;

import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.util.Log;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import top.saymzx.easycontrol.app.entity.AppData;

// 基于Android NsdManager的mDNS扫描/解析工具，用于发现_adb._tcp服务（无线调试）
public class MdnsScanner {
  private static final String TAG = "Easycontrol_mdns";
  // adb无线调试注册的mDNS服务类型
  private static final String SERVICE_TYPE = "_adb._tcp.";
  // 单次resolve超时
  private static final long RESOLVE_TIMEOUT_MS = 2000;
  // err=3(ALREADY_ACTIVE)时的最大重试次数
  private static final int MAX_RETRY = 5;
  // 扫描收集静默超时：自最后一个服务发现后N ms无新服务即提前结束
  private static final long SILENCE_MS = 150;
  // 扫描收集硬上限，防止异常情况下无限等待
  private static final long MAX_COLLECT_MS = 2000;

  // 连接时解析结果的短时缓存（同一次连接中adb与server会各调用一次getIp，避免重复解析）
  private static final long CACHE_TTL_MS = 30000;
  private static String cachedName = null;
  private static String cachedHost = null;
  private static long cachedTime = 0;

  // mDNS设备信息
  public static class MdnsDevice {
    public final String name;
    public final String host;
    public final int port;

    public MdnsDevice(String name, String host, int port) {
      this.name = name;
      this.host = host;
      this.port = port;
    }
  }

  // 判断地址是否为mDNS名称（adb-xxx）
  public static boolean isMdnsName(String address) {
    return address != null && address.startsWith("adb-");
  }

  // 扫描局域网中所有_adb._tcp服务
  // 流程：discover收集服务名(静默超时,100-300ms) → 停止discover → 串行resolve拿IP端口(每个ms级)
  // discover停止后resolve不会因重复onServiceFound触发err=3
  public static List<MdnsDevice> scan() {
    List<MdnsDevice> result = new ArrayList<>();
    NsdManager nsdManager = getNsdManager();
    if (nsdManager == null) {
      Log.e(TAG, "scan: NsdManager不可用");
      return result;
    }
    Set<String> names = new HashSet<>();
    CountDownLatch startedLatch = new CountDownLatch(1);
    final boolean[] startFailed = {false};
    final long[] lastFoundTime = {0};

    NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
      @Override
      public void onStartDiscoveryFailed(String serviceType, int errorCode) {
        Log.e(TAG, "scan onStartDiscoveryFailed: " + errorCode);
        startFailed[0] = true;
        startedLatch.countDown();
      }

      @Override
      public void onStopDiscoveryFailed(String serviceType, int errorCode) {
        Log.e(TAG, "scan onStopDiscoveryFailed: " + errorCode);
      }

      @Override
      public void onDiscoveryStarted(String serviceType) {
        Log.e(TAG, "scan onDiscoveryStarted: " + serviceType);
        startedLatch.countDown();
      }

      @Override
      public void onDiscoveryStopped(String serviceType) {
        Log.e(TAG, "scan onDiscoveryStopped: " + serviceType);
      }

      @Override
      public void onServiceFound(NsdServiceInfo serviceInfo) {
        String name = serviceInfo.getServiceName();
        Log.e(TAG, "scan onServiceFound: " + name);
        lastFoundTime[0] = System.currentTimeMillis();
        // 去重：mDNS会重复广播同一服务名
        synchronized (names) {
          names.add(name);
        }
      }

      @Override
      public void onServiceLost(NsdServiceInfo serviceInfo) {
        Log.e(TAG, "scan onServiceLost: " + serviceInfo.getServiceName());
      }
    };

    try {
      nsdManager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener);
    } catch (Exception e) {
      Log.e(TAG, "scan discoverServices异常: " + e);
      return result;
    }

    // 等待发现启动
    try {
      startedLatch.await(2, TimeUnit.SECONDS);
    } catch (InterruptedException ignored) {
    }
    if (startFailed[0]) return result;

    // 动态收集：自最后一个服务发现后SILENCE_MS无新服务即提前结束，最多等MAX_COLLECT_MS
    long collectStart = System.currentTimeMillis();
    lastFoundTime[0] = collectStart;
    while (true) {
      long now = System.currentTimeMillis();
      if (now - collectStart >= MAX_COLLECT_MS) break;
      if (now - lastFoundTime[0] >= SILENCE_MS) break;
      try {
        Thread.sleep(20);
      } catch (InterruptedException ignored) {
        break;
      }
    }

    // 停止发现（停止后再resolve，避免重复onServiceFound触发err=3）
    try {
      nsdManager.stopServiceDiscovery(listener);
    } catch (Exception e) {
      Log.e(TAG, "scan stopServiceDiscovery异常: " + e);
    }

    // 串行resolve每个服务拿IP和端口
    List<String> nameList;
    synchronized (names) {
      nameList = new ArrayList<>(names);
    }
    Log.e(TAG, "scan 收集到 " + nameList.size() + " 个服务，开始解析");
    for (String name : nameList) {
      MdnsDevice d = resolveDevice(nsdManager, name, RESOLVE_TIMEOUT_MS * MAX_RETRY);
      if (d != null) {
        result.add(d);
        Log.e(TAG, "scan 解析成功: " + d.name + " -> " + d.host + ":" + d.port);
      }
    }
    Log.e(TAG, "scan 完成，有效设备 " + result.size() + " 个");
    return result;
  }

  // 连接时按名称解析单个mDNS服务的IP（即取即用），带短时缓存与err=3重试
  public static String resolveHost(String name, long timeoutMs) {
    String cached = getCachedHost(name);
    if (cached != null) {
      Log.e(TAG, "resolveHost 命中缓存: " + name + " -> " + cached);
      return cached;
    }
    NsdManager nsdManager = getNsdManager();
    if (nsdManager == null) {
      Log.e(TAG, "resolveHost: NsdManager不可用");
      return null;
    }
    Log.e(TAG, "resolveHost 开始解析: " + name);
    MdnsDevice d = resolveDevice(nsdManager, name, timeoutMs);
    if (d != null) {
      putCache(name, d.host);
      Log.e(TAG, "resolveHost 成功: " + name + " -> " + d.host);
      return d.host;
    }
    Log.e(TAG, "resolveHost 失败/超时: " + name);
    return null;
  }

  // 按名称resolve单个服务，带err=3重试，返回含IP端口的MdnsDevice
  private static MdnsDevice resolveDevice(NsdManager nsdManager, String name, long timeoutMs) {
    NsdServiceInfo info = new NsdServiceInfo();
    info.setServiceName(name);
    info.setServiceType(SERVICE_TYPE);
    long deadline = System.currentTimeMillis() + timeoutMs;
    for (int attempt = 0; attempt < MAX_RETRY; attempt++) {
      if (System.currentTimeMillis() >= deadline) break;
      MdnsDevice d = resolveOnce(nsdManager, info);
      if (d != null) return d;
      // err=3(ALREADY_ACTIVE)暂态失败，递增延迟重试
      long delay = 150L * (attempt + 1);
      if (System.currentTimeMillis() + delay >= deadline) break;
      Log.e(TAG, "resolveDevice 重试 " + (attempt + 1) + "/" + MAX_RETRY + ": " + name + " 延迟" + delay + "ms");
      try {
        Thread.sleep(delay);
      } catch (InterruptedException ignored) {
        break;
      }
    }
    return null;
  }

  // 单次resolve
  private static MdnsDevice resolveOnce(NsdManager nsdManager, NsdServiceInfo info) {
    final MdnsDevice[] result = {null};
    CountDownLatch latch = new CountDownLatch(1);
    nsdManager.resolveService(info, new NsdManager.ResolveListener() {
      @Override
      public void onResolveFailed(NsdServiceInfo serviceInfo, int errorCode) {
        Log.e(TAG, "resolveOnce onResolveFailed: " + serviceInfo.getServiceName() + " err=" + errorCode);
        latch.countDown();
      }

      @Override
      public void onServiceResolved(NsdServiceInfo serviceInfo) {
        InetAddress host = serviceInfo.getHost();
        if (host != null) {
          result[0] = new MdnsDevice(serviceInfo.getServiceName(), host.getHostAddress(), serviceInfo.getPort());
        }
        latch.countDown();
      }
    });
    try {
      latch.await(RESOLVE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
    } catch (InterruptedException ignored) {
    }
    return result[0];
  }

  private static NsdManager getNsdManager() {
    return (NsdManager) AppData.applicationContext.getSystemService(Context.NSD_SERVICE);
  }

  private static void putCache(String name, String host) {
    synchronized (MdnsScanner.class) {
      cachedName = name;
      cachedHost = host;
      cachedTime = System.currentTimeMillis();
    }
  }

  private static String getCachedHost(String name) {
    synchronized (MdnsScanner.class) {
      if (name.equals(cachedName) && System.currentTimeMillis() - cachedTime < CACHE_TTL_MS) {
        return cachedHost;
      }
    }
    return null;
  }

}
