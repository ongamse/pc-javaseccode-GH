package org.joychou.RMI;

import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;



public class Server implements Hello {

    private static final String REGISTRY_FILTER_PROPERTY = "sun.rmi.registry.registryFilter";
    private static final String REGISTRY_FILTER =
            "java.lang.String;java.lang.Number;java.rmi.Remote;java.lang.reflect.Proxy;"
                    + "java.rmi.server.UID;java.rmi.server.ObjID;java.rmi.server.RemoteObject;"
                    + "java.rmi.server.RemoteObjectInvocationHandler;java.rmi.server.RMIClientSocketFactory;"
                    + "sun.rmi.server.UnicastRef;sun.rmi.server.UnicastRef2;sun.rmi.transport.LiveRef;"
                    + "sun.rmi.transport.tcp.TCPEndpoint;org.joychou.RMI.Hello;!*";

    public String sayHello() {
        return "Hello Word!";
    }

    public static void main(String args[]) {

        try {
            Server obj = new Server();
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            // Allowlist the classes the registry may deserialize (bind/rebind arguments) so a
            // crafted serialized object cannot trigger a gadget chain; everything else is rejected.
            if (System.getProperty(REGISTRY_FILTER_PROPERTY) == null) {
                System.setProperty(REGISTRY_FILTER_PROPERTY, REGISTRY_FILTER);
            }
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

