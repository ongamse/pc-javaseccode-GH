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
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            // Deserialization allowlist for the registry (JEP 290, Java 8u121+): only the types needed to
            // bind/lookup a Hello stub are accepted; everything else ("!*") is rejected, so a remote
            // attacker cannot get gadget classes deserialized by the registry.
            System.setProperty("sun.rmi.registry.registryFilter",
                    "java.lang.String;java.lang.Number;java.lang.reflect.Proxy;java.rmi.Remote;"
                            + "java.rmi.server.RemoteObject;java.rmi.server.RemoteObjectInvocationHandler;"
                            + "java.rmi.server.UID;java.rmi.activation.ActivationID;"
                            + "java.rmi.dgc.VMID;java.rmi.dgc.Lease;"
                            + "sun.rmi.server.UnicastRef;sun.rmi.transport.LiveRef;"
                            + "sun.rmi.transport.tcp.TCPEndpoint;"
                            + "org.joychou.RMI.Hello;!*");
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

