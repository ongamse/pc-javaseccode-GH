package org.joychou.RMI;

import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;



public class Server implements Hello {

    private static final String REGISTRY_FILTER_PROPERTY = "sun.rmi.registry.registryFilter";
    private static final String REGISTRY_FILTER =
            "java.lang.String;java.lang.Number;java.lang.reflect.Proxy;java.rmi.Remote;"
                    + "java.rmi.server.**;java.rmi.activation.ActivationID;"
                    + "sun.rmi.server.**;sun.rmi.transport.**;"
                    + "org.joychou.RMI.Hello;maxdepth=10;!*";

    public String sayHello() {
        return "Hello Word!";
    }

    public static void main(String args[]) {

        try {
            // JEP 290: restrict what the registry may deserialize to the types needed to bind a remote stub.
            // Must be set before the registry implementation class is initialised.
            if (System.getProperty(REGISTRY_FILTER_PROPERTY) == null) {
                System.setProperty(REGISTRY_FILTER_PROPERTY, REGISTRY_FILTER);
            }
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

