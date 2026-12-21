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
            // JEP 290 deserialization allowlist for the registry: only the types needed to bind/lookup
            // a remote stub are accepted; every other class (gadgets) is rejected ("!*").
            System.setProperty("sun.rmi.registry.registryFilter",
                    "java.lang.String;java.lang.Number;java.lang.reflect.Proxy;java.rmi.Remote;"
                            + "java.rmi.server.*;java.rmi.activation.ActivationID;"
                            + "sun.rmi.server.UnicastRef;sun.rmi.transport.LiveRef;"
                            + "sun.rmi.transport.tcp.TCPEndpoint;!*");
            // Only allow downloading classes from the local classpath, never a remote codebase.
            System.setProperty("java.rmi.server.useCodebaseOnly", "true");
            Server obj = new Server();
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            LocateRegistry.createRegistry(1099);
            Registry registry = LocateRegistry.getRegistry();
            registry.bind("Hello", stub);
            System.out.println("绑定1099端口成功");
        } catch (Exception e) {
            System.err.println("Server exception: " + e.toString());
            e.printStackTrace();
        }
    }
}

