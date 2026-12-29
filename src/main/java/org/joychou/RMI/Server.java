package org.joychou.RMI;

import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;



public class Server implements Hello {

    public String sayHello() {
        return "Hello Word!";
    }

    public static void main(String args[]) {

        try {
            Server obj = new Server();
            // Restrict what the registry may deserialize (allowlist; everything else is rejected).
            // Must be set before the registry is created. An operator-supplied value is kept.
            if (System.getProperty("sun.rmi.registry.registryFilter") == null) {
                System.setProperty("sun.rmi.registry.registryFilter",
                        "java.lang.String;java.lang.Number;java.lang.reflect.Proxy;java.rmi.Remote;"
                                + "java.rmi.server.RemoteObject;java.rmi.server.RemoteObjectInvocationHandler;"
                                + "java.rmi.server.RemoteRef;java.rmi.server.ObjID;java.rmi.server.UID;"
                                + "sun.rmi.server.UnicastRef;sun.rmi.server.UnicastRef2;"
                                + "sun.rmi.transport.LiveRef;sun.rmi.transport.tcp.TCPEndpoint;!*");
            }
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            Registry registry = LocateRegistry.createRegistry(1099);
            registry.bind("Hello", stub);
            System.out.println("绑定1099端口成功");
        } catch (Exception e) {
            System.err.println("Server exception: " + e.toString());
            e.printStackTrace();
        }
    }
}

